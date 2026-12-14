---
name: error_handling
description: Comprehensive error handling guide — DomainError, GlobalExceptionFilter, RFC 9457 (RFC 7807) Problem Details, Prisma error mapping, validation errors for NestJS.
---

# Error Handling — Implementation Guide

> **AI Rule:** All errors bubble up to one global filter. Never swallow errors in services. Never expose raw exceptions to clients. Every error response is RFC 9457 Problem Details (`application/problem+json`). RFC 9457 obsoletes RFC 7807 with the same JSON shape.

---

## Architecture Tree

```text
src/
├── common/
│   ├── errors/
│   │   ├── domain-error.ts              ← Abstract base (no HTTP knowledge)
│   │   ├── error-codes.ts               ← All error code constants (SSOT)
│   │   └── problem.ts                   ← ProblemDetails type + builder (pure)
│   └── filters/
│       └── global-exception.filter.ts   ← @Catch() single entry point (GlobalExceptionFilter)
│
└── modules/<module>/domain/errors/
    └── <condition>.error.ts             ← One concrete DomainError subclass per file
```

**Layer rule:**
- `errors/domain-error.ts`, `errors/error-codes.ts` → domain vocabulary only. Zero HTTP imports.
- `errors/problem.ts` → pure builder for the RFC 9457 payload (used by the filter).
- `filters/global-exception.filter.ts` → the only bridge between errors and HTTP.

---

## Error Lifecycle Flow

NestJS order: **Middleware → Guards → Interceptors (before) → Pipes → Handler → Interceptors (after) → Exception filter**.

```text
HTTP Request
   │
   ▼
Middleware (request id, helmet, CORS)
   │
   ▼
Guards: AccessTokenGuard → PermissionGuard → ThrottlerGuard
   │   ├── Missing / invalid token   → UnauthorizedException → 401
   │   ├── Insufficient permission   → ForbiddenException    → 403
   │   └── Rate limit exceeded       → ThrottlerException    → 429 (+ Retry-After)
   ▼
Interceptors (before)
   │
   ▼
Pipes: global ValidationPipe, ParseSnowflakeIdPipe
   │   └── Invalid DTO / param       → BadRequestException   → 400 (errors[] per field)
   ▼
Controller → Service → Use Case / Entity / Value Object
   │   ├── Business rule violated    → DomainError           → error.statusCode (400/401/403/404/409/422/503)
   │   ├── Prisma P2002              → unique violation      → 409
   │   ├── Prisma P2025              → record not found      → 404
   │   ├── Prisma P2003              → foreign key violation → 409
   │   ├── Prisma P2034              → write conflict/deadlock → 409 (client may retry)
   │   ├── Prisma P2024 / init error → pool timeout / DB down → 503
   │   └── Unknown Error             → runtime bug           → 500
   ▼
GlobalExceptionFilter (@Catch())
   │   → classify → status + code
   │   → log (4xx warn, 5xx error + stack)
   │   → RFC 9457 body, Content-Type: application/problem+json
   ▼
Client
```

---

## Exception → HTTP Mapping

| Exception | HTTP | `code` | Notes |
|---|---|---|---|
| **Domain Level** | | | |
| `DomainError` subclass | `error.statusCode` | `error.code` | Business rule violated. |
| **Prisma (Database) Level** | | | |
| `PrismaClientKnownRequestError` P2002 | 409 Conflict | `CONFLICT` | Unique constraint violation (e.g., email exists). |
| `PrismaClientKnownRequestError` P2025 | 404 Not Found | `NOT_FOUND` | Record to update/delete does not exist. |
| `PrismaClientKnownRequestError` P2003 | 409 Conflict | `CONFLICT` | Foreign key violation (related record missing, or still referenced on delete). |
| `PrismaClientKnownRequestError` P2014 | 409 Conflict | `CONFLICT` | Change violates a required relation. |
| `PrismaClientKnownRequestError` P2000 | 400 Bad Request | `VALIDATION_FAILED` | Value too long for the column (add `@MaxLength` to the DTO). |
| `PrismaClientKnownRequestError` P2034 | 409 Conflict | `WRITE_CONFLICT` | Serialization failure / deadlock — UoW retries first; surface only if retries fail. |
| `PrismaClientKnownRequestError` P2024 | 503 Service Unavailable | `SERVICE_UNAVAILABLE` | Connection pool timeout. |
| `PrismaClientInitializationError` | 503 Service Unavailable | `SERVICE_UNAVAILABLE` | Database down / unreachable. |
| `PrismaClientValidationError` | 500 Internal Error | `INTERNAL_ERROR` | Malformed query = server bug (DTO validation should have caught bad input). |
| **NestJS / HTTP Level** | | | |
| `BadRequestException` (ValidationPipe) | 400 Bad Request | `VALIDATION_FAILED` | `errors[]` with `field` + `message`. |
| `UnauthorizedException` | 401 Unauthorized | `UNAUTHORIZED` | Missing, expired, or invalid token. |
| `ForbiddenException` | 403 Forbidden | `FORBIDDEN` | Valid token, insufficient permission. |
| `NotFoundException` | 404 Not Found | `NOT_FOUND` | Unknown route. |
| `PayloadTooLargeException` | 413 | `PAYLOAD_TOO_LARGE` | Body / upload over the limit. |
| `UnsupportedMediaTypeException` | 415 | `UNSUPPORTED_MEDIA_TYPE` | Wrong content type. |
| `ThrottlerException` | 429 | `RATE_LIMITED` | Also send `Retry-After`. |
| `HttpException` (fallback) | `getStatus()` | derived from status | Any other HTTP exception. |
| **System Level** | | | |
| `Error` (unknown) | 500 | `INTERNAL_ERROR` | Message masked; details only in logs. |

---

## 1. `domain-error.ts`

Abstract base. All business exceptions extend this. Zero NestJS / HTTP imports.

```typescript
// src/common/errors/domain-error.ts
import type { ErrorCode } from './error-codes';

export abstract class DomainError extends Error {
  constructor(
    message: string,
    public readonly code: ErrorCode,
    public readonly statusCode: number = 400,
  ) {
    super(message);
    this.name = this.constructor.name;
    Error.captureStackTrace?.(this, this.constructor);
  }
}
```

---

## 2. `error-codes.ts`

Single source of truth for all error code strings. Never use raw string literals in `throw` statements.

```typescript
// src/common/errors/error-codes.ts
export const ERROR_CODES = {
  // Generic (used by the filter)
  VALIDATION_FAILED:         'VALIDATION_FAILED',
  UNAUTHORIZED:              'UNAUTHORIZED',
  FORBIDDEN:                 'FORBIDDEN',
  NOT_FOUND:                 'NOT_FOUND',
  CONFLICT:                  'CONFLICT',
  WRITE_CONFLICT:            'WRITE_CONFLICT',
  PAYLOAD_TOO_LARGE:         'PAYLOAD_TOO_LARGE',
  UNSUPPORTED_MEDIA_TYPE:    'UNSUPPORTED_MEDIA_TYPE',
  RATE_LIMITED:              'RATE_LIMITED',
  SERVICE_UNAVAILABLE:       'SERVICE_UNAVAILABLE',
  INTERNAL_ERROR:            'INTERNAL_ERROR',

  // Auth
  EMAIL_ALREADY_EXISTS:      'EMAIL_ALREADY_EXISTS',
  USER_NOT_FOUND:            'USER_NOT_FOUND',
  USER_NOT_VERIFIED:         'USER_NOT_VERIFIED',
  INVALID_CREDENTIALS:       'INVALID_CREDENTIALS',
  INVALID_TOKEN:             'INVALID_TOKEN',
  TOKEN_EXPIRED:             'TOKEN_EXPIRED',
  INVALID_OTP:               'INVALID_OTP',
  OTP_EXPIRED:               'OTP_EXPIRED',
  ACCOUNT_LOCKED:            'ACCOUNT_LOCKED',
  PASSWORD_POLICY_VIOLATION: 'PASSWORD_POLICY_VIOLATION',
  INVALID_EMAIL_FORMAT:      'INVALID_EMAIL_FORMAT',
  INVALID_PASSWORD_FORMAT:   'INVALID_PASSWORD_FORMAT',
  INVALID_ID:                'INVALID_ID',
  INVALID_CURSOR:            'INVALID_CURSOR',
  INVALID_QR_DATA:           'INVALID_QR_DATA',

  // Infrastructure
  DATABASE_ERROR:            'DATABASE_ERROR',
  CACHE_ERROR:               'CACHE_ERROR',
  EMAIL_SERVICE_ERROR:       'EMAIL_SERVICE_ERROR',
} as const;

export type ErrorCode = (typeof ERROR_CODES)[keyof typeof ERROR_CODES];
```

---

## 3. `problem.ts`

RFC 9457 [Problem Details](https://www.rfc-editor.org/rfc/rfc9457) type and a pure builder. `type` is a stable URI per error code (documentation page), `about:blank` is not used.

```typescript
// src/common/errors/problem.ts
export interface ProblemFieldError {
  field?: string;      // present on validation errors — maps to a form field
  message: string;
}

export interface ProblemDetails {
  type: string;        // URI identifying the problem type (stable per code)
  title: string;       // short, human-readable summary of the problem TYPE
  status: number;      // HTTP status code
  detail: string;      // explanation of THIS occurrence (user-safe)
  instance: string;    // the request path
  // Extensions (allowed by RFC 9457)
  code: string;        // machine-readable, from ERROR_CODES
  traceId: string;     // correlates with server logs (X-Request-Id)
  errors?: ProblemFieldError[];
}

const PROBLEM_BASE_URI = 'https://api.example.com/problems';

export function buildProblem(p: Omit<ProblemDetails, 'type'>): ProblemDetails {
  return {
    type: `${PROBLEM_BASE_URI}/${p.code.toLowerCase().replace(/_/g, '-')}`,
    ...p,
    ...(p.errors?.length ? { errors: p.errors } : {}),
  };
}
```

---

## 4. Concrete Domain Errors

One file per condition in `domain/errors/`. Named after the business event, not the HTTP code. Messages never echo user input (no emails, ids) — they end up in logs.

```typescript
// src/modules/auth/domain/errors/email-already-exists.error.ts
export class EmailAlreadyExistsError extends DomainError {
  constructor() {
    super('Email is already registered', ERROR_CODES.EMAIL_ALREADY_EXISTS, 409);
  }
}

// src/modules/auth/domain/errors/invalid-credentials.error.ts
export class InvalidCredentialsError extends DomainError {
  constructor() {
    super('Invalid email or password', ERROR_CODES.INVALID_CREDENTIALS, 401);
  }
}

// src/modules/auth/domain/errors/account-locked.error.ts
export class AccountLockedError extends DomainError {
  constructor() {
    super('Account is temporarily locked', ERROR_CODES.ACCOUNT_LOCKED, 403);
  }
}
```

**Throw inside the Use Case — never catch to hide:**

```typescript
// src/modules/auth/application/use-cases/register-user.usecase.ts
@Injectable()
export class RegisterUserUseCase {
  constructor(@Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort) {}

  async execute(command: RegisterUserCommand): Promise<User> {
    const existing = await this.userRepository.findByEmail(command.email);
    if (existing) throw new EmailAlreadyExistsError();   // bubbles to the filter
    // ...
  }
}
```

### Status guide

| Status | Use for |
|---|---|
| 400 | Malformed input (DTO / value-object format) |
| 401 | Credentials, OTP or token not accepted — client must re-authenticate |
| 403 | Identity known but not allowed now (locked, unverified, missing permission) |
| 404 | Resource does not exist (or belongs to another tenant) |
| 409 | Duplicate / state conflict / write conflict |
| 422 | Well-formed request that breaks a business rule |
| 503 | A dependency (DB, cache, email) is unavailable — retryable |

---

## 4b. Value Object Validation

Value Objects validate invariants at construction time and throw DomainError subclasses:

```typescript
// src/modules/auth/domain/errors/invalid-email-format.error.ts
export class InvalidEmailFormatError extends DomainError {
  constructor() {
    super('Invalid email format', ERROR_CODES.INVALID_EMAIL_FORMAT, 400);
  }
}

// src/modules/auth/domain/value-objects/email.vo.ts
export class Email {
  private constructor(private readonly value: string) {}

  static create(email: string): Email {
    const normalized = email.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) {
      throw new InvalidEmailFormatError();
    }
    return new Email(normalized);
  }

  getValue(): string {
    return this.value;
  }
}
```

| ✅ Do | ❌ Never |
|---|---|
| Throw a DomainError subclass for validation failures | Throw raw `Error` for validation failures |
| Use ERROR_CODES constants | Inline error code strings |
| Keep messages generic and user-safe | Put the invalid value (PII) in the message |

---

## 5. `global-exception.filter.ts`

The single `@Catch()` filter. Catches Domain, Prisma, Validation, HTTP, and unknown errors and returns RFC 9457 Problem Details.

```typescript
// src/common/filters/global-exception.filter.ts
import { ArgumentsHost, BadRequestException, Catch, ExceptionFilter, HttpException, HttpStatus, Injectable } from '@nestjs/common';
import { ThrottlerException } from '@nestjs/throttler';
import { Prisma } from '@prisma/client';
import type { Request, Response } from 'express';
import { DomainError } from '../errors/domain-error';
import { ERROR_CODES } from '../errors/error-codes';
import { buildProblem, type ProblemFieldError } from '../errors/problem';
import { LoggerService } from '../observability/logger/logger.service';

interface Classified {
  status: number;
  code: string;
  title: string;
  detail: string;
  errors?: ProblemFieldError[];
}

@Catch()
@Injectable()
export class GlobalExceptionFilter implements ExceptionFilter {
  constructor(private readonly logger: LoggerService) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<Request>();
    if (response.headersSent) return;

    const c = this.classify(exception);
    const traceId = String(request.headers['x-request-id'] ?? 'unknown');   // set by RequestIdMiddleware
    const body = buildProblem({ ...c, instance: request.originalUrl, traceId });

    if (c.status >= 500) {
      this.logger.error(`${request.method} ${request.originalUrl} → ${c.status}`, 'GlobalExceptionFilter', exception instanceof Error ? exception.stack : undefined, { traceId, code: c.code });
    } else {
      this.logger.warn(`${request.method} ${request.originalUrl} → ${c.status}`, 'GlobalExceptionFilter', undefined, { traceId, code: c.code });
    }

    response.status(c.status).type('application/problem+json').send(JSON.stringify(body));
  }

  private classify(e: unknown): Classified {
    if (e instanceof DomainError) {
      return { status: e.statusCode, code: e.code, title: this.titleFor(e.statusCode), detail: e.message };
    }
    if (e instanceof Prisma.PrismaClientKnownRequestError) return this.mapPrisma(e);
    if (e instanceof Prisma.PrismaClientInitializationError) {
      return { status: 503, code: ERROR_CODES.SERVICE_UNAVAILABLE, title: 'Service Unavailable', detail: 'Database is unavailable' };
    }
    if (e instanceof BadRequestException) return this.mapValidation(e);
    if (e instanceof ThrottlerException) {
      return { status: 429, code: ERROR_CODES.RATE_LIMITED, title: 'Too Many Requests', detail: 'Rate limit exceeded' };
    }
    if (e instanceof HttpException) {
      const status = e.getStatus();
      return { status, code: this.codeFor(status), title: this.titleFor(status), detail: e.message };
    }
    return { status: 500, code: ERROR_CODES.INTERNAL_ERROR, title: 'Internal Server Error', detail: 'An unexpected error occurred' };
  }

  private mapValidation(e: BadRequestException): Classified {
    const res = e.getResponse();
    const messages = typeof res === 'object' && res !== null ? (res as { message?: unknown }).message : res;
    const errors: ProblemFieldError[] = (Array.isArray(messages) ? messages : [messages])
      .filter((m): m is string => typeof m === 'string')
      .map((message) => ({ field: message.split(' ')[0], message }));
    return { status: 400, code: ERROR_CODES.VALIDATION_FAILED, title: 'Bad Request', detail: 'Validation failed', errors };
  }

  private mapPrisma(e: Prisma.PrismaClientKnownRequestError): Classified {
    switch (e.code) {
      case 'P2002': return { status: 409, code: ERROR_CODES.CONFLICT, title: 'Conflict', detail: 'Resource already exists' };
      case 'P2025': return { status: 404, code: ERROR_CODES.NOT_FOUND, title: 'Not Found', detail: 'Resource not found' };
      case 'P2003':
      case 'P2014': return { status: 409, code: ERROR_CODES.CONFLICT, title: 'Conflict', detail: 'Related resource conflict' };
      case 'P2000': return { status: 400, code: ERROR_CODES.VALIDATION_FAILED, title: 'Bad Request', detail: 'Value too long' };
      case 'P2034': return { status: 409, code: ERROR_CODES.WRITE_CONFLICT, title: 'Conflict', detail: 'Concurrent update, please retry' };
      case 'P2024': return { status: 503, code: ERROR_CODES.SERVICE_UNAVAILABLE, title: 'Service Unavailable', detail: 'Database is busy' };
      default:      return { status: 500, code: ERROR_CODES.DATABASE_ERROR, title: 'Internal Server Error', detail: 'Database operation failed' };
    }
  }

  private codeFor(status: number): string {
    const map: Record<number, string> = {
      400: ERROR_CODES.VALIDATION_FAILED, 401: ERROR_CODES.UNAUTHORIZED, 403: ERROR_CODES.FORBIDDEN,
      404: ERROR_CODES.NOT_FOUND, 409: ERROR_CODES.CONFLICT, 413: ERROR_CODES.PAYLOAD_TOO_LARGE,
      415: ERROR_CODES.UNSUPPORTED_MEDIA_TYPE, 429: ERROR_CODES.RATE_LIMITED, 503: ERROR_CODES.SERVICE_UNAVAILABLE,
    };
    return map[status] ?? ERROR_CODES.INTERNAL_ERROR;
  }

  private titleFor(status: number): string {
    const map: Record<number, string> = {
      400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 409: 'Conflict',
      413: 'Payload Too Large', 415: 'Unsupported Media Type', 422: 'Unprocessable Content',
      429: 'Too Many Requests', 500: 'Internal Server Error', 503: 'Service Unavailable',
    };
    return map[status] ?? 'Error';
  }
}
```

> Use `exceptionFactory` on the global `ValidationPipe` to keep `property` + constraint per field when you need exact `field` values instead of parsing the message.

---

## 6. Register the filter

Register through DI so it can inject the logger:

```typescript
// app.module.ts
providers: [{ provide: APP_FILTER, useClass: GlobalExceptionFilter }]
```

---

## 7. Error Response Shape (the only format)

```http
HTTP/1.1 400 Bad Request
Content-Type: application/problem+json
X-Request-Id: 4bf92f3577b34da6a3ce929d0e0e4736
```

```json
{
  "type": "https://api.example.com/problems/validation-failed",
  "title": "Bad Request",
  "status": 400,
  "detail": "Validation failed",
  "instance": "/v1/auth/register",
  "code": "VALIDATION_FAILED",
  "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
  "errors": [
    { "field": "email", "message": "email must be a valid email" }
  ]
}
```

| Field | Description | RFC 9457 |
|---|---|---|
| `type` | URI identifying the problem type (stable per `code`) | Standard |
| `title` | Short summary of the problem type | Standard |
| `status` | HTTP status code as an integer | Standard |
| `detail` | Explanation of this occurrence (user-safe) | Standard |
| `instance` | The request path | Standard |
| `code` | Machine-readable error code from `ERROR_CODES` | Extension |
| `traceId` | Correlates the response with server logs | Extension |
| `errors[]` | Per-field validation errors | Extension |

---

## 8. Mandatory Rules

| ✅ Do | ❌ Never |
|---|---|
| Throw `DomainError` subclasses from use cases, entities, value objects | Throw `HttpException` from service/domain layer |
| Let errors bubble — the filter catches everything | `try/catch` just to swallow an error silently |
| Use `ERROR_CODES` constants for all codes | Inline error code strings (`'USER_NOT_FOUND'`) |
| Include `field` on every validation error | Return validation errors without field context |
| Respond with `application/problem+json` | Mix envelopes (`{status, data}`) with Problem Details |
| Mask unknown error messages | Expose stack traces or Prisma internals to clients |
| Use `DomainError` in Value Objects | Throw raw `Error` in Value Objects |
| Send `Retry-After` with 429 / 503 when known | Leave clients guessing when to retry |

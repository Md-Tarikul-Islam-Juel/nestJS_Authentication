---
name: error_handling
description: Comprehensive error handling guide — DomainError, GlobalExceptionFilter, RFC 7807, Prisma error mapping, validation errors for NestJS.
---

# Error Handling — Implementation Guide

> **AI Rule:** All errors bubble up through one global filter. Never swallow errors in services. Never expose raw exceptions to clients.

---

## Architecture Tree

```text
src/
└── common/
    ├── errors/
    │   ├── domain-error.ts              ← Abstract base (no HTTP knowledge)
    │   ├── error-codes.ts               ← All error code constants (SSOT)
    │   └── problem.ts                   ← RFC 7807 ProblemDetails + factory helpers
    │
    ├── filters/
    │   └── global-exception.filter.ts   ← @Catch() single entry point
    │
    └── response/
        ├── response.types.ts            ← ApiResponse, ErrorApiResponse types
        └── response.helper.ts           ← Pure builder functions

src/modules/<domain>/
└── errors/
    └── <domain>.errors.ts              ← Concrete DomainError subclasses
```

**Layer rule:**
- `errors/domain-error.ts`, `errors/error-codes.ts` → domain vocabulary only. Zero HTTP imports.
- `errors/problem.ts` → RFC 7807 payload factory for ad-hoc error responses (guards, controllers).
- `response/` → standardized API envelope (`ApiResponse`, `ErrorApiResponse`) and builders.
- `filters/global-exception.filter.ts` → the only bridge between domain errors and HTTP (`GlobalApiExceptionFilter`).

---

## Error Lifecycle Flow

```text
HTTP Request
NestJS Error Lifecycle Flow
===========================

1. Incoming HTTP Request
   └── A client sends a request to the NestJS API
       Example:
       POST /api/users


2. Request Validation Layer
   └── Global ValidationPipe
       ├── Purpose:
       │   ├── Validates request body, params, and query
       │   ├── Uses DTO classes
       │   └── Uses class-validator decorators
       │
       ├── Example:
       │   └── Checks whether email is valid, name is required, age is number, etc.
       │
       ├── If validation fails:
       │   └── Throws BadRequestException
       │       ├── HTTP Status: 400
       │       └── Error message contains validation errors
       │
       └── If validation passes:
           └── Request goes to the next layer


3. Authentication and Authorization Layer
   └── Guards
       ├── JwtAuthGuard
       │   ├── Purpose:
       │   │   └── Verifies whether the JWT access token is valid
       │   │
       │   ├── If token is missing or invalid:
       │   │   └── Throws UnauthorizedException
       │   │       └── HTTP Status: 401
       │   │
       │   └── If token is valid:
       │       └── User information is attached to request
       │
       └── RolesGuard
           ├── Purpose:
           │   └── Checks whether the authenticated user has the required role
           │
           ├── If user does not have permission:
           │   └── Throws ForbiddenException
           │       └── HTTP Status: 403
           │
           └── If role is allowed:
               └── Request goes to the controller


4. Controller Layer
   └── Controller Method
       ├── Purpose:
       │   ├── Receives the validated request
       │   ├── Extracts body, params, query, and user
       │   └── Calls the service or use case
       │
       └── Example:
           └── usersController.createUser(createUserDto)


5. Service / Use Case Layer
   └── Business Logic Execution
       ├── Purpose:
       │   ├── Applies business rules
       │   ├── Communicates with repository/database layer
       │   └── Returns success response or throws error
       │
       ├── Possible Business Errors:
       │   ├── DomainError
       │   │   ├── Reason:
       │   │   │   └── Business rule violated
       │   │   └── Example:
       │   │       └── User cannot withdraw more than available balance
       │   │
       │   └── NotFoundException
       │       ├── Reason:
       │       │   └── Requested resource does not exist
       │       └── Example:
       │           └── User not found
       │
       ├── Possible Prisma Errors:
       │   ├── PrismaError P2002
       │   │   ├── Meaning:
       │   │   │   └── Unique constraint violation
       │   │   └── Example:
       │   │       └── Email already exists
       │   │
       │   ├── PrismaError P2025
       │   │   ├── Meaning:
       │   │   │   └── Record not found
       │   │   └── Example:
       │   │       └── Update failed because record does not exist
       │   │
       │   ├── PrismaError P2003
       │   │   ├── Meaning:
       │   │   │   └── Foreign key constraint violation
       │   │   └── Example:
       │   │       └── Creating order with invalid userId
       │   │
       │   └── PrismaInitError
       │       ├── Meaning:
       │       │   └── Database connection problem
       │       └── Example:
       │           └── Database server is unreachable
       │
       └── Possible Unknown Error:
           └── Error
               ├── Reason:
               │   └── Unexpected runtime bug
               └── Example:
                   └── Cannot read property of undefined


6. Global Exception Handling Layer
   └── GlobalExceptionFilter @Catch()
       ├── Purpose:
       │   └── Catches all exceptions thrown from:
       │       ├── ValidationPipe
       │       ├── Guards
       │       ├── Controllers
       │       ├── Services / Use Cases
       │       └── Database / Prisma layer
       │
       ├── Main Responsibilities:
       │   ├── Identify exception type
       │   ├── Convert exception into proper HTTP status code
       │   ├── Prepare a standard error response format
       │   ├── Attach request metadata
       │   └── Log the error properly
       │
       ├── Error Classification:
       │   ├── BadRequestException
       │   │   └── HTTP 400
       │   ├── UnauthorizedException
       │   │   └── HTTP 401
       │   ├── ForbiddenException
       │   │   └── HTTP 403
       │   ├── NotFoundException
       │   │   └── HTTP 404
       │   ├── DomainError
       │   │   └── HTTP 400 / 409 depending on business case
       │   ├── Prisma P2002
       │   │   └── HTTP 409 Conflict
       │   ├── Prisma P2025
       │   │   └── HTTP 404 Not Found
       │   ├── Prisma P2003
       │   │   └── HTTP 400 Bad Request / 409 Conflict
       │   ├── PrismaInitError
       │   │   └── HTTP 503 Service Unavailable
       │   └── Unknown Error
       │       └── HTTP 500 Internal Server Error
       │
       ├── Metadata Attached:
       │   ├── traceId
       │   ├── request path
       │   ├── request method
       │   └── timestamp
       │
       ├── Logging:
       │   ├── Logs error message
       │   ├── Logs method and path
       │   ├── Logs traceId
       │   └── Logs stack trace only for 5xx errors
       │
       └── Final Response:
           └── RFC 7807 Problem Details Response


7. Final Error Response Sent to Client
   └── Rfc7807ErrorResponse
       ├── type: "https://httpstatuses.com/400"
       ├── title: "Bad Request"
       ├── status: 400
       ├── detail: "Validation failed"
       ├── instance: "/api/users"
       ├── errors: []          (Extension)
       ├── traceId: "..."      (Extension)
       └── timestamp: "..."    (Extension)
```

### Compact Version
```text
HTTP Request
   │
   ▼
ValidationPipe
   │
   ├── Invalid DTO
   │      └── BadRequestException → GlobalExceptionFilter → 400 Response
   │
   ▼
JwtAuthGuard
   │
   ├── Missing / Invalid Token
   │      └── UnauthorizedException → GlobalExceptionFilter → 401 Response
   │
   ▼
RolesGuard
   │
   ├── Insufficient Permission
   │      └── ForbiddenException → GlobalExceptionFilter → 403 Response
   │
   ▼
Controller
   │
   ▼
Service / Use Case
   │
   ├── Business Rule Error
   │      └── DomainError → GlobalExceptionFilter → 400 / 409 Response
   │
   ├── Prisma P2002
   │      └── Unique Constraint → GlobalExceptionFilter → 409 Response
   │
   ├── Prisma P2025
   │      └── Record Not Found → GlobalExceptionFilter → 404 Response
   │
   ├── Prisma P2003
   │      └── Foreign Key Error → GlobalExceptionFilter → 400 / 409 Response
   │
   ├── PrismaInitError
   │      └── DB Unreachable → GlobalExceptionFilter → 503 Response
   │
   └── Unknown Error
          └── Runtime Bug → GlobalExceptionFilter → 500 Response
```
---

## Exception → HTTP Mapping

| Exception | HTTP | `status` field | Reason / Notes |
|---|---|---|---|
| **Domain Level** | | | |
| `DomainError` | `error.statusCode` | `error` / `fail` | Business logic violated. Code from `error.code`. |
| **Prisma (Database) Level** | | | |
| `PrismaClientKnownRequestError` P2002 | 409 Conflict | `error` | Unique constraint violation (e.g., email exists). |
| `PrismaClientKnownRequestError` P2025 | 404 Not Found | `error` | Record to update/delete does not exist. |
| `PrismaClientKnownRequestError` P2003 | 400 Bad Request | `error` | Foreign key constraint violation (e.g., invalid relation). |
| `PrismaClientKnownRequestError` P2014 | 400 Bad Request | `error` | Action violates a required relation between records. |
| `PrismaClientKnownRequestError` P2000 | 400 Bad Request | `fail` | Value provided is too long for the column's type. |
| `PrismaClientInitializationError` | 503 Service Unavail | `error` | Database is down or connection pool exhausted. |
| `PrismaClientValidationError` | 400 Bad Request | `fail` | Malformed query (usually caught by TS, but can happen dynamically). |
| **NestJS / HTTP Level** | | | |
| `BadRequestException` | 400 Bad Request | `fail` | Usually thrown by `ValidationPipe` for invalid DTOs. Extracts `messages[]`. |
| `UnauthorizedException` | 401 Unauthorized | `error` | Missing, expired, or invalid JWT token. |
| `ForbiddenException` | 403 Forbidden | `error` | Valid token, but insufficient permissions/roles. |
| `NotFoundException` | 404 Not Found | `error` | Route does not exist, or explicit 404 throw. |
| `PayloadTooLargeException` | 413 Payload Large | `fail` | Request body exceeds configured limits (e.g., file uploads). |
| `UnsupportedMediaTypeException`| 415 Unsupported | `fail` | Wrong content-type (e.g., sending XML instead of JSON). |
| `ThrottlerException` | 429 Too Many Req | `error` | Rate limit exceeded. |
| `HttpException` (fallback) | `getStatus()` | `error` | Any other built-in or custom HTTP exception. |
| **System Level** | | | |
| `Error` (unknown) | 500 Internal Error | `error` | Unhandled runtime bug. Original message masked in production. |

---

## 1. `domain-error.ts`

Abstract base. All business exceptions extend this. Zero NestJS / HTTP imports.

```typescript
// src/common/errors/domain-error.ts
export abstract class DomainError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode: number = 400,
  ) {
    super(message);
    this.name = this.constructor.name;
    Error.captureStackTrace(this, this.constructor);
  }
}
```

---

## 2. `error-codes.ts`

Single source of truth for all error code strings. Never use raw string literals in `throw` statements.

```typescript
// src/common/errors/error-codes.ts
export const ERROR_CODES = {
  // Auth
  EMAIL_ALREADY_EXISTS:      'EMAIL_ALREADY_EXISTS',
  USER_NOT_FOUND:            'USER_NOT_FOUND',
  INVALID_CREDENTIALS:       'INVALID_CREDENTIALS',
  INVALID_OTP:               'INVALID_OTP',
  OTP_EXPIRED:               'OTP_EXPIRED',
  ACCOUNT_LOCKED:            'ACCOUNT_LOCKED',
  PASSWORD_POLICY_VIOLATION: 'PASSWORD_POLICY_VIOLATION',

  // Infrastructure
  DATABASE_ERROR:            'DATABASE_ERROR',
  CACHE_ERROR:               'CACHE_ERROR',
  EMAIL_SERVICE_ERROR:       'EMAIL_SERVICE_ERROR',
} as const;

export type ErrorCode = keyof typeof ERROR_CODES;
```

---

## 3. `problem.ts`

RFC 7807 [Problem Details](https://www.rfc-editor.org/rfc/rfc7807) types and static factory. Use when a guard or controller must return a problem payload directly; most API errors still flow through `GlobalApiExceptionFilter` → `buildErrorResponse()`.

```typescript
// src/common/errors/problem.ts
export interface ProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  instance?: string;
  code?: string;
  errors?: Record<string, string[]>;
}

export class Problem {
  static create(status: number, title: string, detail: string, code?: string, errors?: Record<string, string[]>): ProblemDetails {
    return { type: `https://httpstatus.es/${status}`, title, status, detail, code, errors };
  }

  static badRequest(detail: string, code?: string, errors?: Record<string, string[]>): ProblemDetails {
    return this.create(400, 'Bad Request', detail, code, errors);
  }

  static unauthorized(detail: string, code?: string): ProblemDetails {
    return this.create(401, 'Unauthorized', detail, code);
  }

  static forbidden(detail: string, code?: string): ProblemDetails {
    return this.create(403, 'Forbidden', detail, code);
  }

  static notFound(detail: string, code?: string): ProblemDetails {
    return this.create(404, 'Not Found', detail, code);
  }

  static conflict(detail: string, code?: string): ProblemDetails {
    return this.create(409, 'Conflict', detail, code);
  }

  static internalServerError(detail: string, code?: string): ProblemDetails {
    return this.create(500, 'Internal Server Error', detail, code);
  }
}
```

**Example (guard returning RFC 7807 directly):**

```typescript
import { Problem } from '@common/errors/problem';

throw new UnauthorizedException(Problem.unauthorized('Invalid token', 'INVALID_TOKEN'));
```

---

## 4. Concrete Domain Errors

One file per module. Named after the business event, not the HTTP code.

```typescript
// src/modules/auth/errors/auth.errors.ts
import { DomainError } from '@common/errors/domain-error';
import { ERROR_CODES } from '@common/errors/error-codes';

export class EmailAlreadyExistsError extends DomainError {
  constructor() {
    super('Email is already registered', ERROR_CODES.EMAIL_ALREADY_EXISTS, 409);
  }
}

export class UserNotFoundError extends DomainError {
  constructor() {
    super('User not found', ERROR_CODES.USER_NOT_FOUND, 404);
  }
}

export class InvalidCredentialsError extends DomainError {
  constructor() {
    super('Invalid email or password', ERROR_CODES.INVALID_CREDENTIALS, 401);
  }
}
```

**Throw inside Use Case — never catch:**

```typescript
// src/modules/auth/application/use-cases/register.usecase.ts
export class RegisterUseCase {
  constructor(private readonly userRepo: UserRepository) {}

  async execute(command: RegisterCommand): Promise<void> {
    const existing = await this.userRepo.findByEmail(command.email);
    if (existing) throw new EmailAlreadyExistsError();  // bubbles to filter
  }
}
```

---

## 4b. Value Object Validation

Value Objects validate invariants at construction time. Use DomainError subclasses for validation failures:

```typescript
// src/modules/auth/domain/errors/invalid-email-format.error.ts
export class InvalidEmailFormatError extends DomainError {
  constructor(email: string) {
    super(`Invalid email format: ${email}`, ERROR_CODES.INVALID_EMAIL_FORMAT, 400);
  }
}

// src/modules/auth/domain/errors/invalid-password-format.error.ts
export class InvalidPasswordFormatError extends DomainError {
  constructor() {
    super('Password must be a valid bcrypt hash', ERROR_CODES.INVALID_PASSWORD_FORMAT, 400);
  }
}
```

**Value Objects using DomainError:**

```typescript
// src/modules/auth/domain/value-objects/email.vo.ts
export class Email {
  private constructor(private readonly value: string) {
    this.validate(value);
  }

  static create(email: string): Email {
    return new Email(email);
  }

  private validate(email: string): void {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      throw new InvalidEmailFormatError(email);
    }
  }
}
```

**Rules for Value Objects:**
| ✅ Do | ❌ Never |
|---|---|
| Throw DomainError subclass for validation failures | Throw raw `Error` for validation failures |
| Use ERROR_CODES constants | Inline error code strings |
| Provide meaningful context in error message | Generic error messages |

---

## 5. `response.types.ts`

Shared contracts for the standardized API response envelope (success and error).

```typescript
// src/common/response/response.types.ts
export interface ApiErrorDetail {
  field?: string;    // present on validation errors — maps to form field
  message: string;
  code?: string;     // machine-readable, from ERROR_CODES
}

export interface Rfc7807ErrorResponse {
  type: string;      // URI reference that identifies the problem type
  title: string;     // Short, human-readable summary of the problem
  status: number;    // HTTP status code
  detail: string;    // Human-readable explanation specific to this occurrence
  instance?: string; // URI reference that identifies the specific occurrence

  // Custom Extensions (Allowed by RFC 7807)
  errors?: ApiErrorDetail[];
  traceId: string;
  timestamp: string;
}
```

---

## 6. `response.helper.ts`

Pure functions to build `ApiResponse` / `ErrorApiResponse` payloads (used by the global filter).

```typescript
// src/common/response/response.helper.ts
import { Rfc7807ErrorResponse, ApiErrorDetail } from './response.types';

export function buildRfc7807Response(options: {
  type?: string;
  title: string;
  status: number;
  detail: string;
  instance?: string;
  errors?: ApiErrorDetail[];
  traceId: string;
}): Rfc7807ErrorResponse {
  return {
    type: options.type ?? `https://httpstatuses.com/${options.status}`,
    title: options.title,
    status: options.status,
    detail: options.detail,
    instance: options.instance,
    ...(options.errors?.length ? { errors: options.errors } : {}),
    traceId: options.traceId,
    timestamp: new Date().toISOString(),
  };
}
```

---

## 7. `global-exception.filter.ts`

The single `@Catch()` filter. Catches Domain, Prisma, Validation, HTTP, and unknown errors, translating them into `ErrorApiResponse` via `buildErrorResponse()` / `buildValidationErrorResponse()`.

```typescript
// src/common/filters/global-exception.filter.ts
import {
  ArgumentsHost, BadRequestException, Catch,
  ExceptionFilter, HttpException, HttpStatus, Logger,
} from '@nestjs/common';
import { Prisma } from '../../platform/prisma/client';
import { Request, Response } from 'express';
import { DomainError } from '../errors/domain-error';
import { buildRfc7807Response } from '../response/response.helper';
import { ApiErrorDetail } from '../response/response.types';

@Catch()
export class GlobalExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger(GlobalExceptionFilter.name);

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx      = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request  = ctx.getRequest<Request>();

    if (response.headersSent) return;

    const traceId = (request.headers['x-trace-id'] as string) ?? this.generateTraceId();
    let title  = 'Internal Server Error';
    let detail = 'An unexpected error occurred';
    let status = HttpStatus.INTERNAL_SERVER_ERROR;
    let errors: ApiErrorDetail[] | undefined = undefined;

    // 1. Domain Errors (Business Logic)
    if (exception instanceof DomainError) {
      title  = 'Business Rule Violation';
      detail = exception.message;
      status = exception.statusCode;
      errors = [{ message: exception.message, code: exception.code }];
    } 
    // 2. Prisma Database Errors
    else if (exception instanceof Prisma.PrismaClientKnownRequestError) {
      const mapped = this.mapPrisma(exception);
      title  = 'Database Error';
      detail = mapped.message;
      status = mapped.status;
      errors = [{ message: mapped.message, code: exception.code }];
    } 
    else if (exception instanceof Prisma.PrismaClientValidationError) {
      title  = 'Database Validation Error';
      detail = 'Malformed database query';
      status = HttpStatus.BAD_REQUEST;
      errors = [{ message: 'Database validation error', code: 'VALIDATION_ERROR' }];
    } 
    else if (exception instanceof Prisma.PrismaClientInitializationError) {
      title  = 'Service Unavailable';
      detail = 'Database connection error';
      status = HttpStatus.SERVICE_UNAVAILABLE;
      errors = [{ message: 'Database connection error', code: 'SERVICE_UNAVAILABLE' }];
    } 
    // 3. Request Validation Errors (class-validator)
    else if (exception instanceof BadRequestException) {
      const res = exception.getResponse() as any;
      title  = res?.error ?? 'Bad Request';
      detail = 'Validation failed';
      status = HttpStatus.BAD_REQUEST;
      
      if (Array.isArray(res?.message)) {
        errors = res.message.map((msg: any) => {
          if (typeof msg === 'string') return { message: msg, code: 'VALIDATION_ERROR' };
          return {
            field: msg.property,
            message: msg.constraints ? Object.values(msg.constraints)[0] as string : 'Invalid field',
            code: 'VALIDATION_ERROR',
          };
        });
      } else {
        errors = [{ message: res?.message ?? 'Bad request', code: 'VALIDATION_ERROR' }];
      }
    } 
    // 4. NestJS Standard HTTP Exceptions (Throttler, Auth, NotFound, etc.)
    else if (exception instanceof HttpException) {
      const res = exception.getResponse();
      title  = exception.name;
      detail = typeof res === 'string' ? res : (res as any).message ?? exception.message;
      status = exception.getStatus();
      errors = [{ message: detail, code: this.codeFor(status) }];
    } 
    // 5. JWT Fallback Errors (If thrown outside of guards)
    else if (exception instanceof Error && exception.name === 'TokenExpiredError') {
      title  = 'Unauthorized';
      detail = 'Token has expired';
      status = HttpStatus.UNAUTHORIZED;
      errors = [{ message: detail, code: 'TOKEN_EXPIRED' }];
    }
    else if (exception instanceof Error && exception.name === 'JsonWebTokenError') {
      title  = 'Unauthorized';
      detail = 'Invalid token';
      status = HttpStatus.UNAUTHORIZED;
      errors = [{ message: detail, code: 'INVALID_TOKEN' }];
    }
    // 6. Unhandled Exceptions
    else {
      const isProd = process.env.NODE_ENV === 'production';
      detail = isProd ? 'An unexpected error occurred' : (exception instanceof Error ? exception.message : 'Unknown error');
      errors = [{ message: detail, code: 'INTERNAL_ERROR' }];
    }

    // Build the RFC 7807 Payload
    const body = buildRfc7807Response({
      title,
      status,
      detail,
      instance: request.url,
      errors,
      traceId,
    });

    // Logging Strategy: Warn for client errors (4xx), Error + Stack for server errors (5xx)
    if (status >= 500) {
      this.logger.error(`[${traceId}] ${request.method} ${request.url} — ${body.detail}`, exception instanceof Error ? exception.stack : String(exception));
    } else {
      this.logger.warn(`[${traceId}] ${request.method} ${request.url} — ${body.detail}`);
    }

    response.status(status).json(body);
  }

  private mapPrisma(e: Prisma.PrismaClientKnownRequestError): { message: string; status: number } {
    switch (e.code) {
      case 'P2002': return { message: `${(e.meta?.target as string[])?.[0] ?? 'Field'} already exists`, status: HttpStatus.CONFLICT };
      case 'P2025': return { message: 'Resource not found',                                              status: HttpStatus.NOT_FOUND };
      case 'P2003': return { message: 'Cannot delete — a related record still exists',                   status: HttpStatus.BAD_REQUEST };
      case 'P2014': return { message: 'Action violates a required relation between records',             status: HttpStatus.BAD_REQUEST };
      case 'P2000': return { message: 'Value provided is too long for the column',                       status: HttpStatus.BAD_REQUEST };
      default:      return { message: 'Database operation failed',                                       status: HttpStatus.INTERNAL_SERVER_ERROR };
    }
  }

  private codeFor(status: number): string {
    const map: Record<number, string> = {
      400: 'BAD_REQUEST', 401: 'UNAUTHORIZED', 403: 'FORBIDDEN',
      404: 'NOT_FOUND',   409: 'CONFLICT',     413: 'PAYLOAD_TOO_LARGE',
      415: 'UNSUPPORTED_MEDIA_TYPE', 422: 'UNPROCESSABLE_ENTITY', 
      429: 'TOO_MANY_REQUESTS', 500: 'INTERNAL_ERROR', 503: 'SERVICE_UNAVAILABLE',
    };
    return map[status] ?? 'ERROR';
  }

  private generateTraceId(): string {
    return `${Date.now()}-${Math.random().toString(36).substring(2, 10)}`;
  }
}
```

---

## 8. Register in `main.ts`

```typescript
app.useGlobalFilters(new GlobalApiExceptionFilter());
```

---

## 9. Error Response Shapes

### 9a. Global filter envelope (`ErrorApiResponse`)

`GlobalApiExceptionFilter` returns the standardized API envelope:

```json
{
  "status": "error",
  "message": "Validation failed",
  "data": null,
  "errors": [
    { "field": "email", "message": "email must be a valid email", "code": "VALIDATION_ERROR" }
  ],
  "meta": {
    "path": "/api/v1/auth/register",
    "method": "POST",
    "traceId": "1714735200000-ab3f92",
    "timestamp": "2025-05-03T09:00:00.000Z"
  }
}
```

### 9b. RFC 7807 Problem Details (`problem.ts`)

For ad-hoc responses, use `Problem` from `src/common/errors/problem.ts`:

```json
{
  "type": "https://httpstatuses.com/400",
  "title": "Bad Request",
  "status": 400,
  "detail": "Validation failed",
  "instance": "/api/v1/auth/register",
  "errors": [
    { "field": "email", "message": "email must be a valid email", "code": "VALIDATION_ERROR" }
  ],
  "traceId": "1714735200000-ab3f92",
  "timestamp": "2025-05-03T09:00:00.000Z"
}
```

| Field | Description | RFC Standard |
|---|---|---|
| `type` | URI identifying the problem type (defaults to HTTP status doc). | Required |
| `title` | Short, human-readable summary of the problem type (`Bad Request`, `Business Rule Violation`). | Required |
| `status` | The HTTP status code as an integer. | Required |
| `detail` | Human-readable explanation specific to this exact occurrence. | Required |
| `instance` | URI reference identifying the exact occurrence (the request path). | Optional |
| `errors[]` | Custom Extension: Array of specific field errors or reasons. | Extension |
| `traceId` | Custom Extension: ID to correlate client error with server logs. | Extension |
| `timestamp` | Custom Extension: ISO 8601 string of when it happened. | Extension |

---

## 10. Mandatory Rules

| ✅ Do | ❌ Never |
|---|---|
| Throw `DomainError` subclasses from services | Throw `HttpException` from service/domain layer |
| Let errors bubble — filter catches everything | `try/catch` just to swallow an error silently |
| Use `ERROR_CODES` constants for all codes | Inline error code strings (`'USER_NOT_FOUND'`) |
| Include `field` on every validation error | Return validation errors without field context |
| Mask unknown error messages in production | Expose stack traces or Prisma internals to clients |
| Use `DomainError` in Value Objects | Throw raw `Error` in Value Objects |

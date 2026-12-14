---
name: nestjs-error-handling
description: Error handling for this NestJS backend - DomainError hierarchy, ERROR_CODES, one global @Catch() filter producing RFC 7807, exception→HTTP mapping (Nest, Prisma, JWT), validation errors, logging and masking. Use when throwing, mapping or formatting errors.
---

# Error Handling

## Flow
`ValidationPipe (400) → Guards (401/403) → Controller → Use case (DomainError) → Adapter (Prisma errors)` → **one global `@Catch()` filter** → RFC 7807 response. Nothing else formats errors.

## Files
- `common/errors/domain-error.ts` — abstract base, zero HTTP imports:
```ts
export abstract class DomainError extends Error {
  constructor(message: string, public readonly code: ErrorCode, public readonly statusCode = 400) {
    super(message); this.name = new.target.name;
  }
}
```
- `common/errors/error-codes.ts` — `ERROR_CODES = {USER_NOT_FOUND: 'USER_NOT_FOUND', …} as const`; every code lives here (SSOT).
- `common/errors/problem.ts` — `Problem.badRequest|unauthorized|forbidden|notFound|conflict(detail, code)` for guards that must build a payload themselves.
- `common/filters/global-exception.filter.ts` — registered once (`APP_FILTER` or `app.useGlobalFilters`).
- `modules/<m>/domain/errors/<condition>.error.ts` — one class per business condition:
```ts
export class EmailAlreadyExistsError extends DomainError {
  constructor() { super('Email is already registered', ERROR_CODES.EMAIL_ALREADY_EXISTS, 409); }
}
```

## Mapping (inside the filter)
| Exception | Status | code |
|---|---|---|
| `DomainError` | `e.statusCode` | `e.code` |
| `BadRequestException` from ValidationPipe | 400 | `VALIDATION_ERROR`, one `errors[]` item per field `{field, message}` |
| Prisma P2002 unique | 409 | `CONFLICT` (field from `meta.target`) |
| Prisma P2025 not found | 404 | `NOT_FOUND` |
| Prisma P2003 FK / P2014 relation | 409 / 400 | `CONFLICT` / `BAD_REQUEST` |
| Prisma P2000 too long | 400 | `BAD_REQUEST` |
| Prisma P2034 serialization/deadlock | 409 (client may retry) | `CONFLICT` |
| `PrismaClientValidationError` | 400 (log as bug) | `BAD_REQUEST` |
| `PrismaClientInitializationError` | 503 | `SERVICE_UNAVAILABLE` |
| `TokenExpiredError` / `JsonWebTokenError` | 401 | `TOKEN_EXPIRED` / `INVALID_TOKEN` |
| `ThrottlerException` | 429 + `Retry-After` | `TOO_MANY_REQUESTS` |
| other `HttpException` | `getStatus()` | derived from status |
| unknown `Error` | 500, message masked in production | `INTERNAL_ERROR` |

## Response (RFC 7807, `Content-Type: application/problem+json`)
```json
{"type":"https://api.clemon.com/errors/problem-details","title":"Conflict","status":409,
 "detail":"Email is already registered","instance":"/v1/auth/signup","code":"EMAIL_ALREADY_EXISTS",
 "errors":[{"field":"email","message":"must be an email","code":"VALIDATION_ERROR"}],
 "meta":{"path":"/v1/auth/signup","method":"POST","traceId":"<x-request-id>","timestamp":"2026-01-01T00:00:00.000Z"}}
```
Built with `buildRFC7807ErrorResponse` / `buildRFC7807ValidationErrorResponse` (`common/response/response.helper.ts`); `meta.traceId` = the request's `x-request-id` (`common/observability/x-request-id.middleware.ts`). Success responses use a different envelope (see `nestjs-rest-api`).

## Rules
- Domain/application throw `DomainError` subclasses only — never `HttpException`, never raw `Error` (incl. value-object validation).
- Let errors bubble; `try/catch` only to add context and re-throw, translate an infra error into a domain error, or for explicit best-effort work (log + continue, e.g. "email failed but signup succeeded").
- Never `catch` inside a UoW closure without re-throwing (it commits).
- Codes from `ERROR_CODES` only; messages user-safe (no SQL, stack, internal IDs, or whether an email exists on auth endpoints).
- Log 5xx with stack at `error`, 4xx at `warn` without stack; include traceId, method, path; redact PII/secrets (body passwords, tokens).
- Check `response.headersSent` before writing. GraphQL context: separate GraphQL filter maps the same errors to `GraphQLError` extensions.

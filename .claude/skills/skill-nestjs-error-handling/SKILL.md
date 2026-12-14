---
name: nestjs-error-handling
description: DomainError classes, ERROR_CODES, the global ProblemDetailsFilter (auth-endpoint vs RFC 7807 formats), exception→HTTP mapping. Use when throwing, catching, mapping or formatting errors.
---

# Error Handling (nestJS_Authentication)

All HTTP errors bubble to **one** filter: `ProblemDetailsFilter` (`common/filters/problem-details.filter.ts`, registered in `main.ts` via `useGlobalFilters`). GraphQL uses `GqlExceptionFilter` (`common/filters/gql-exception.filter.ts`, `APP_FILTER` in `app-graphql.module.ts`, currently disabled).

## Define
```ts
// common/errors/domain-error.ts — no HTTP imports
export abstract class DomainError extends Error {
  constructor(message: string, public readonly code: string, public readonly statusCode = 400) { super(message); this.name = this.constructor.name; }
}
// modules/auth/domain/errors/email-already-exists.error.ts
export class EmailAlreadyExistsError extends DomainError {
  constructor(email: string) { super(`Email ${email} already exists`, ERROR_CODES.EMAIL_ALREADY_EXISTS, 409); }
}
```
- Codes only from `ERROR_CODES` (`common/errors/error-codes.ts`): EMAIL_ALREADY_EXISTS, USER_NOT_FOUND, INVALID_CREDENTIALS, USER_NOT_VERIFIED, INVALID_OTP, OTP_EXPIRED, ACCOUNT_LOCKED, PASSWORD_POLICY_VIOLATION, DATABASE_ERROR, CACHE_ERROR, EMAIL_SERVICE_ERROR. Add new codes there first.
- One class per condition in `modules/<m>/domain/errors/<condition>.error.ts`.

## Two response formats (chosen by URL)
| Request URL | Body |
|---|---|
| contains `/auth/` | `{"success": false, "message": "<message>"}` — matches the auth `BaseResponseDto` the clients expect |
| anything else | RFC 7807: `{"type": "https://api.example.com/problems/<code-or-status>", "title", "status", "detail", "instance", "code"?, "traceId"}` |
`traceId` = `request.id` or `x-request-id`. Special case: `INVALID_CREDENTIALS` on `/auth/change-password` → message `"Failed to change password"`. Changing either format is an API break → version it.

## Mapping
| Exception | Status | Message |
|---|---|---|
| `DomainError` | `statusCode` | `message` |
| `BadRequestException` (ValidationPipe) | 400 | first/joined validation messages |
| Prisma P2002 | 409 | `<field> already exists` |
| Prisma P2025 | 404 | `Resource doesn't exist or you don't have permission` |
| Prisma P2003 | 400 | `Error on deleting the resource` |
| other Prisma known error | 500 | `Database operation failed` |
| `PrismaClientValidationError` | 400 | `Database validation error` |
| `PrismaClientInitializationError` | 503 | database connection message (details logged, not returned) |
| other `HttpException` | its status | its message |
| unknown | 500 | `Internal server error` |
Gaps vs. the saas standard (fix when touching the filter): no P2034/P2014/P2000 mapping, no JWT error mapping, no `errors[]` field list, no `application/problem+json` content type.

## Rules
- Domain/application throw `DomainError` subclasses only; never `HttpException` (two legacy `UnauthorizedException`s remain in `RefreshTokenUseCase` — replacing them changes the `/auth/refresh-token` 401 body).
- `try/catch` only to add context and rethrow, translate infra → domain error, or for deliberate best-effort work (e.g. OTP email failure must not fail signup — log and continue). Never swallow inside a UoW closure.
- Messages user-safe: no SQL, stack or internal IDs; auth errors must not reveal whether an account exists.
- The filter already guards `headersSent` and has a fallback send path — keep both if editing it; log 5xx with stack, never log request passwords (body is redacted).

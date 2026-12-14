---
name: error
description: Domain Error patterns - DomainError subclasses and HTTP mapping for NestJS Clean Architecture
---

# Domain Error Pattern

Domain errors represent business-rule violations. Use cases throw them; the global `ProblemDetailsFilter` turns them into HTTP responses. Full filter rules: skill `nestjs-error-handling`.

## Location
- Base class: `src/common/errors/domain-error.ts`
- Codes: `src/common/errors/error-codes.ts` (`ERROR_CODES`) — add a new code here first
- One class per condition: `src/modules/{module}/domain/errors/{condition}.error.ts`

## Error Handling Flow

```
UseCase throws DomainError(message, code, statusCode)
    ↓
ProblemDetailsFilter (global)
    ↓
/auth/* → {success: false, message}      other routes → RFC 7807 Problem Details
```

## Base Class

```typescript
// common/errors/domain-error.ts — no HTTP imports
export abstract class DomainError extends Error {
  constructor(
    message: string,
    public readonly code: string,
    public readonly statusCode: number = 400
  ) {
    super(message);
    this.name = this.constructor.name;
  }
}
```

## Domain Error Examples

```typescript
// domain/errors/invalid-credentials.error.ts
export class InvalidCredentialsError extends DomainError {
  constructor() {
    super('Invalid credentials', ERROR_CODES.INVALID_CREDENTIALS, 401);
  }
}

// domain/errors/invalid-token.error.ts
/** Presented token is missing its session claims or no longer matches the allowlist (revoked/reused). */
export class InvalidTokenError extends DomainError {
  constructor() {
    super('Invalid token', ERROR_CODES.INVALID_TOKEN, 401);
  }
}
```

## Response Formats

```jsonc
// /auth/* routes
{"success": false, "message": "Invalid credentials"}

// all other routes (RFC 7807)
{
  "type": "https://api.example.com/problems/invalid-credentials",
  "title": "InvalidCredentials",
  "status": 401,
  "detail": "Invalid credentials",
  "instance": "/v1/users/me",
  "code": "INVALID_CREDENTIALS",
  "traceId": "..."
}
```

## Auth Errors → HTTP Status

| Domain Error              | Code                   | HTTP Status |
| ------------------------- | ---------------------- | ----------- |
| `InvalidCredentialsError` | `INVALID_CREDENTIALS`  | 401         |
| `InvalidTokenError`       | `INVALID_TOKEN`        | 401         |
| `InvalidOtpError`         | `INVALID_OTP`          | 401         |
| `AccountLockedError`      | `ACCOUNT_LOCKED`       | 401         |
| `UserNotVerifiedError`    | `USER_NOT_VERIFIED`    | 403         |
| `UserNotFoundError`       | `USER_NOT_FOUND`       | 404         |
| `EmailAlreadyExistsError` | `EMAIL_ALREADY_EXISTS` | 409         |
| `EmailServiceError`       | `EMAIL_SERVICE_ERROR`  | 500         |
| `CacheError`              | `CACHE_ERROR`          | 503         |

## Error Naming

| Pattern                          | Example                         |
| -------------------------------- | ------------------------------- |
| `<condition>.error.ts`           | `invalid-credentials.error.ts`  |
| `<entity>-not-found.error.ts`    | `user-not-found.error.ts`       |
| `<field>-already-exists.error.ts` | `email-already-exists.error.ts` |

## Best Practices

1. **Extend `DomainError`** - Never throw `HttpException` (or its subclasses) from domain or application code.
2. **Codes from `ERROR_CODES`** - Add the code there before creating the class.
3. **User-safe messages** - No SQL, stack traces or internal IDs.
4. **Don't reveal accounts** - Sign-in, OTP and password-reset flows answer an unknown email with the same error as a wrong secret (`InvalidCredentialsError` / `InvalidOtpError`).
5. **try/catch only to** translate an infrastructure failure into a domain error, or for deliberate best-effort work that logs and continues.

## Do's and Don'ts

| Do                                   | Don't                                 |
| ------------------------------------ | ------------------------------------- |
| ✅ Throw domain errors in use cases  | ❌ Throw HTTP errors in use cases     |
| ✅ Let the global filter format them | ❌ Catch errors in every controller   |
| ✅ One class per condition           | ❌ Reuse one error with many meanings |
| ✅ Map status in the error class     | ❌ Hardcode statuses in controllers   |

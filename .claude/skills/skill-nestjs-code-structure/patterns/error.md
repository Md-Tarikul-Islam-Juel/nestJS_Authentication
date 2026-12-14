---
name: error
description: Domain Error patterns - DomainError subclasses for NestJS Clean Architecture (full filter rules in skill-nestjs-error-handling)
---

# Domain Error Pattern

Domain errors represent business rule violations. Full filter and response rules: [ERROR_HANDLING.md](../../skill-nestjs-error-handling/patterns/ERROR_HANDLING.md).

## Location
- Base class: `src/common/errors/domain-error.ts`
- Codes: `src/common/errors/error-codes.ts` (`ERROR_CODES`, add the code here first)
- One class per condition: `src/modules/{module}/domain/errors/{condition}.error.ts`

## Error Handling Flow

```
UseCase / Entity / Value Object throws DomainError(message, code, status)
    ↓
GlobalExceptionFilter (@Catch(), the only place that knows HTTP)
    ↓
RFC 9457 Problem Details (Content-Type: application/problem+json)
    ↓
HTTP Response (status from the error)
```

## Base Class

```typescript
// common/errors/domain-error.ts — zero HTTP / NestJS imports
export abstract class DomainError extends Error {
  constructor(
    message: string,
    public readonly code: ErrorCode,
    public readonly statusCode: number = 400,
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
    super('Invalid email or password', ERROR_CODES.INVALID_CREDENTIALS, 401);
  }
}

// domain/errors/user-not-found.error.ts
export class UserNotFoundError extends DomainError {
  constructor() {
    super('User not found', ERROR_CODES.USER_NOT_FOUND, 404);
  }
}

// domain/errors/email-already-exists.error.ts
export class EmailAlreadyExistsError extends DomainError {
  constructor() {
    super('Email is already registered', ERROR_CODES.EMAIL_ALREADY_EXISTS, 409);
  }
}

// domain/errors/account-locked.error.ts
export class AccountLockedError extends DomainError {
  constructor(public readonly retryAfterMinutes?: number) {
    super('Account is temporarily locked', ERROR_CODES.ACCOUNT_LOCKED, 403);
  }
}
```

Messages never include the email, ids or other input — the client already knows what it sent, and logs must stay PII-free.

## RFC 9457 Problem Details Structure

```json
{
  "type": "https://api.example.com/problems/invalid-credentials",
  "title": "Invalid Credentials",
  "status": 401,
  "detail": "Invalid email or password",
  "instance": "/v1/auth/sessions",
  "code": "INVALID_CREDENTIALS",
  "traceId": "4bf92f3577b34da6a3ce929d0e0e4736"
}
```

## Error → HTTP Status Mapping

| Domain Error              | Code                    | HTTP Status |
| ------------------------- | ----------------------- | ----------- |
| ValidationError (DTO)     | `VALIDATION_FAILED`     | 400         |
| InvalidEmailFormatError   | `INVALID_EMAIL_FORMAT`  | 400         |
| InvalidCredentialsError   | `INVALID_CREDENTIALS`   | 401         |
| InvalidOtpError           | `INVALID_OTP`           | 401         |
| InvalidTokenError         | `INVALID_TOKEN`         | 401         |
| AccountLockedError        | `ACCOUNT_LOCKED`        | 403         |
| UserNotVerifiedError      | `USER_NOT_VERIFIED`     | 403         |
| UserNotFoundError         | `USER_NOT_FOUND`        | 404         |
| EmailAlreadyExistsError   | `EMAIL_ALREADY_EXISTS`  | 409         |
| Business rule violated    | `<RULE_CODE>`           | 422         |
| CacheError / EmailServiceError | `CACHE_ERROR` / `EMAIL_SERVICE_ERROR` | 503 |

**Why these:** 401 = credentials/token not accepted (re-authenticate); 403 = identity known but not allowed right now (locked, unverified); 422 = valid request that breaks a business rule; 503 = a dependency is down (retryable).

## Error Naming

| Pattern                            | Example                         |
| ---------------------------------- | ------------------------------- |
| `<condition>.error.ts`             | `invalid-credentials.error.ts`  |
| `<entity>-not-found.error.ts`      | `user-not-found.error.ts`       |
| `<field>-already-exists.error.ts`  | `email-already-exists.error.ts` |
| Class `<Condition>Error`           | `InvalidCredentialsError`       |

## Best Practices

1. **Extend `DomainError`** - Never plain `Error` and never `HttpException` in domain/application code.
2. **Codes from `ERROR_CODES`** - No inline strings.
3. **Global Exception Filter** - The single place that maps errors to HTTP.
4. **RFC 9457** - Every error response is Problem Details JSON.
5. **No account enumeration** - Sign-in / OTP / reset answer an unknown email with the same error as a wrong secret.

## Do's and Don'ts

| Do                                  | Don't                               |
| ----------------------------------- | ----------------------------------- |
| ✅ Throw domain errors in UseCase   | ❌ Throw HTTP errors in UseCase     |
| ✅ Use the global exception filter  | ❌ Catch errors in every controller |
| ✅ Follow RFC 9457 format           | ❌ Return custom error format       |
| ✅ One class per condition per file | ❌ Reuse one error for many meanings |
| ✅ Map status in the error class    | ❌ Hardcode statuses in controllers |

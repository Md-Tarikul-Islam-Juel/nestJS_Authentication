---
name: error
description: Domain Error patterns - custom error classes for NestJS Clean Architecture following error_handling.md
---

# Domain Error Pattern

Domain errors represent business rule violations. Follow [error_handling.md](../error_handling/ERROR_HANDLING.md) principles.

## Error Handling Flow (from error_handling.md)

```
UseCase throws DomainError
    ↓
Global Exception Filter
    ↓
RFC 7807 Problem Details
    ↓
HTTP Response (mapped status code)
```

## Domain Error Examples

```typescript
// domain/errors/invalid-credentials.error.ts
export class InvalidCredentialsError extends Error {
  constructor() {
    super('Invalid email or password');
    this.name = 'InvalidCredentialsError';
  }
}

// domain/errors/user-not-found.error.ts
export class UserNotFoundError extends Error {
  constructor(identifier: string) {
    super(`User not found: ${identifier}`);
    this.name = 'UserNotFoundError';
  }
}

// domain/errors/email-already-exists.error.ts
export class EmailAlreadyExistsError extends Error {
  constructor(email: string) {
    super(`Email already exists: ${email}`);
    this.name = 'EmailAlreadyExistsError';
  }
}

// domain/errors/account-locked.error.ts
export class AccountLockedError extends Error {
  constructor(reason?: string) {
    super(reason ? `Account locked: ${reason}` : 'Account is locked');
    this.name = 'AccountLockedError';
  }
}
```

## RFC 7807 Problem Details Structure

```typescript
// Error response format (RFC 7807)
{
  "type": "https://api.example.com/errors/INVALID_CREDENTIALS",
  "title": "Invalid Credentials",
  "status": 401,
  "detail": "Invalid email or password",
  "instance": "/auth/sign-in",
  "code": "INVALID_CREDENTIALS"
}
```

## Error → HTTP Status Mapping (from error_handling.md)

| Domain Error            | HTTP Status |
| ----------------------- | ----------- |
| InvalidCredentialsError | 401         |
| UserNotFoundError       | 404         |
| EmailAlreadyExistsError | 409         |
| AccountLockedError      | 403         |
| ValidationError         | 400         |
| InvalidOtpError         | 400         |

## Error Naming

| Pattern                          | Example                         |
| -------------------------------- | ------------------------------- |
| `<Condition>.error.ts`           | `invalid-credentials.error.ts`  |
| `<Entity>NotFound.error.ts`      | `user-not-found.error.ts`       |
| `<Entity>AlreadyExists.error.ts` | `email-already-exists.error.ts` |

## Best Practices

1. **Domain Exceptions** - Throw custom domain errors for business rule violations
2. **Global Exception Filter** - Catch all errors centrally (see error_handling.md)
3. **RFC 7807** - Use structured JSON response format
4. **Domain → HTTP Mapping** - Map errors to HTTP codes in one place

## Do's and Don'ts

| Do                                | Don't                               |
| --------------------------------- | ----------------------------------- |
| ✅ Throw domain errors in UseCase | ❌ Throw HTTP errors in UseCase     |
| ✅ Use global exception filter     | ❌ Catch errors in every controller |
| ✅ Follow RFC 7807 format         | ❌ Return custom error format       |
| ✅ Map to proper HTTP status      | ❌ Use wrong status codes           |

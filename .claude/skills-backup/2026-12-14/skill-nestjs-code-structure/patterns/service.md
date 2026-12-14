---
name: service
description: Service patterns - application facade and shared application services for NestJS Clean Architecture
---

# Service Pattern

Two kinds of application services exist. Know which one you are writing.

| Kind | Example | Called by | Contains |
| ---- | ------- | --------- | -------- |
| **Facade service** | `AuthService` | Controller | Command building + one use case call per method. Nothing else. |
| **Shared application service** | `SessionTokenService`, `OtpService`, `LastActivityTrackService` | Use cases, interceptors, cron | One cohesive concern used by **several** use cases |

## Flow

```
Controller → Facade service → UseCase → (shared services, ports)
```

## Facade Service

```typescript
// application/services/auth.service.ts
/**
 * Thin facade used by the controller: build a command from the input, run one use case, return its result.
 */
@Injectable()
export class AuthService {
  constructor(
    private readonly signInUseCase: SignInUseCase,
    private readonly changePasswordUseCase: ChangePasswordUseCase
  ) {}

  async signIn(input: SignInInput): Promise<SignInResult> {
    const command = SignInCommand.fromInput(input);
    return this.signInUseCase.execute(command);
  }

  async changePassword(input: ChangePasswordInput, user: AuthUser): Promise<PasswordUpdatedResult> {
    const command = ChangePasswordCommand.fromInput(input, user.id);
    return this.changePasswordUseCase.execute(command);
  }
}
```

Every method has the same two lines: `const command = ...` then `return this.xUseCase.execute(command)`. Parameters are named `input` (plus context such as `user`). Constructor order matches method order, grouped by flow.

## Shared Application Service

```typescript
// application/services/session-token.service.ts
/** Issues and rotates session tokens. Shared by sign-in, OTP sign-in, OAuth sign-in and refresh. */
@Injectable()
export class SessionTokenService {
  async startSession(user: User): Promise<Tokens> { /* sid + jti → allowlist → sign */ }
  async rotateSession(user: User, sessionId: string, presentedJti: string): Promise<Tokens> { /* ... */ }
}
```

## When to create what

| Situation                                        | Put it in                                   |
| ------------------------------------------------ | ------------------------------------------- |
| A business action exposed by an endpoint         | New use case + one facade method            |
| Logic used by exactly one use case               | A private method inside that use case       |
| One concern reused by several use cases          | Shared application service                  |
| Pure entity rule (`isLocked`, `markAsVerified`)  | The entity                                  |
| Data access                                      | Repository port + adapter                   |

## Service Naming

| Pattern                   | Example                                           |
| ------------------------- | ------------------------------------------------- |
| `<Domain>Service` (facade) | `AuthService`                                    |
| `<Concern>Service` (shared) | `SessionTokenService`, `OtpService`             |

## Best Practices

1. **Facade stays thin** - No `if`, no repository, no Prisma, no HTTP.
2. **Inputs, not DTOs** - Type parameters with `application/types/*-inputs.type.ts`.
3. **Results, not response DTOs** - Return the use case's result type.
4. **No grab-bag services** - A service that mixes unrelated helpers (`UserService` with find/create/authenticate/update) must be split into the use cases that use each part.
5. **Use cases never call use cases** - Share through a shared service or the entity instead.

## Do's and Don'ts

| Do                                              | Don't                                       |
| ----------------------------------------------- | ------------------------------------------- |
| ✅ One use case call per facade method          | ❌ Business logic in the facade             |
| ✅ Build the command in the facade              | ❌ Pass `Request` / DTO classes deeper      |
| ✅ Shared services for real shared concerns     | ❌ Helper services used by a single caller  |
| ✅ Throw domain errors (from use cases)         | ❌ Throw `HttpException`                    |

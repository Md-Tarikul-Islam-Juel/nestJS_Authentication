---
name: usecase
description: Use case patterns - one business action per class for NestJS Clean Architecture
---

# Use Case Pattern

A use case encapsulates **one business action**. It is the only place where that action's rules live.

## Location
`src/modules/{module}/application/use-cases/{action}.use-case.ts`

## Flow

```
Service calls UseCase.execute(command)
    ↓
UseCase loads entities through ports
    ↓
UseCase applies rules (entity methods + checks) → throws DomainError on violation
    ↓
UseCase writes through ports (repository / UoW)
    ↓
UseCase returns a result type
```

## Command Use Case

```typescript
// application/use-cases/change-password.use-case.ts
/** A logged-in user changes their password. */
@Injectable()
export class ChangePasswordUseCase {
  private readonly saltRounds: number;

  constructor(
    configService: ConfigService,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort
  ) {
    this.saltRounds = configService.getOrThrow<number>('authConfig.bcryptSaltRounds');
  }

  async execute(command: ChangePasswordCommand): Promise<PasswordUpdatedResult> {
    // 1. Load
    const user = await this.userRepository.findById(command.userId);
    if (!user) throw new UserNotFoundError();
    if (!user.verified) throw new UserNotVerifiedError();

    // 2. Rules
    const currentPasswordMatches = await this.passwordHasher.compare(command.currentPassword, user.getPassword().getHashedValue());
    if (!currentPasswordMatches || command.newPassword === command.currentPassword) {
      throw new InvalidCredentialsError();
    }

    // 3. Write
    const newHash = await this.passwordHasher.hash(command.newPassword, this.saltRounds);
    await this.userRepository.updatePassword(user.id, newHash);

    // 4. Result
    return {success: true, message: AUTH_MESSAGES.PASSWORD_UPDATED};
  }
}
```

## Creating an entity

```typescript
// application/use-cases/oauth-sign-in.use-case.ts (private helper)
const user = User.create({
  email: Email.create(command.email),
  password: Password.create(passwordHash),
  firstName: command.firstName || null,
  lastName: command.lastName || null,
  verified: true,
  loginSource: command.loginSource,
  mfaEnabled: command.mfaEnabled ?? false
});
return this.userRepository.save(user);
```

## Multiple writes → Unit of Work

```typescript
const createdUser = await this.uow.withTransaction(tx =>
  this.userRepository.withTx(tx).upsertPendingUser({...})
);
```

## Result Types
Use cases return a result type from `application/types/auth-results.type.ts` (`SignInResult`, `PasswordUpdatedResult`, ...). Its shape matches the response DTO, so the controller returns it directly. Build user fields with `UserMapper` (never spread the entity).

## Use Case Naming

| Pattern                         | Example                                         |
| ------------------------------- | ----------------------------------------------- |
| `<action>.use-case.ts`          | `change-password.use-case.ts`, `sign-in.use-case.ts` |
| `<Action><Entity?>UseCase`      | `ChangePasswordUseCase`, `LogoutAllDevicesUseCase` |

## Best Practices

1. **Single responsibility** - One action per use case; split flows with different rules (change vs reset password).
2. **Ports only** - Inject ports by token (`@Inject(X_PORT)`), never adapters, `PrismaService` or `tx.user.*`.
3. **Config** - Read once in the constructor with `getOrThrow` (defaults live in `config/*.config.ts`).
4. **Entities** - `User.create()` for new, repository returns `User.restore()`d entities; use entity methods for rules.
5. **Errors** - Throw `DomainError` subclasses. Auth errors must not reveal whether an account exists (unknown email → same error as wrong password / wrong OTP).
6. **Best-effort side effects** - `try/catch` only to log-and-continue (e.g. OTP email after sign-up) or to translate infra → domain error.
7. **Shared steps** - Use a shared application service (`SessionTokenService`, `OtpService`); never call another use case.

## Do's and Don'ts

| Do                                  | Don't                                         |
| ----------------------------------- | --------------------------------------------- |
| ✅ Descriptive action names         | ❌ Generic names like `process` / `handle`    |
| ✅ One action per class             | ❌ Boolean flags that switch flows            |
| ✅ `User.create()` / entity methods | ❌ Positional `new User(...)` with 16 args    |
| ✅ Inject ports                     | ❌ Inject Prisma or concrete adapters         |
| ✅ Throw domain errors              | ❌ Throw `HttpException` / plain `Error`      |
| ✅ UoW for multi-step writes        | ❌ `$transaction` inside a use case           |
| ✅ Log security-relevant failures   | ❌ Log passwords, OTPs or tokens              |

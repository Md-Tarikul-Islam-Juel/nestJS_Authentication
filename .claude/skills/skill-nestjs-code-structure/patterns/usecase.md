---
name: usecase
description: Use case patterns - command/query handlers for NestJS Clean Architecture
---

# Use Case Pattern

Use cases encapsulate business logic - single action per use case.

## Location
`src/modules/{module}/application/use-cases/{action}.usecase.ts`

## Flow: Service → UseCase → Repository Port

```
Service calls UseCase.execute(command)
    ↓
UseCase applies business rules (entity methods + checks)
    ↓
UseCase calls Repository / other ports (injected by token)
    ↓
UseCase returns a Domain Entity (or a result type)
```

## Command Use Case

```typescript
// application/use-cases/create-user.usecase.ts
import { nextSnowflakeId } from '@common/utils/snowflake.util';

@Injectable()
export class CreateUserUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
  ) {}

  async execute(command: CreateUserCommand): Promise<User> {
    // 1. Check duplicates (input shape is already validated by the DTO)
    const existing = await this.userRepository.findByEmail(Email.create(command.email));
    if (existing) {
      throw new EmailAlreadyExistsError();
    }

    // 2. Hash password through a port
    const passwordHash = await this.passwordHasher.hash(command.password);

    // 3. Create entity — Snowflake id generated HERE, never by the DB
    const now = this.clock.now(); // CLOCK_PORT — never new Date() in a use case
    const user = new User({
      id: nextSnowflakeId(),
      email: Email.create(command.email),
      password: Password.create(passwordHash),
      firstName: command.firstName,
      lastName: command.lastName,
      verified: false,
      createdAt: now,
      updatedAt: now,
    });

    // 4. Save and return the entity
    return this.userRepository.create(user);
  }
}
```

## Query Use Case

```typescript
// application/use-cases/get-user-by-id.usecase.ts
@Injectable()
export class GetUserByIdUseCase {
  constructor(@Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort) {}

  async execute(query: GetUserByIdQuery): Promise<User> {
    const user = await this.userRepository.findById(query.id);
    if (!user) {
      throw new UserNotFoundError();
    }
    return user;
  }
}
```

## Multiple Writes → Unit of Work

```typescript
return this.uow.withTransaction(async (tx) => {
  const saved = await this.userRepository.withTx(tx).save(user);
  // Domain event in the SAME transaction (OUTBOX_PORT) — published after commit by the outbox relay
  await this.outbox.add([AuthEvents.userRegistered(saved.id, now)], tx);
  return saved;
});
```

No external calls (email, HTTP, queue) inside the transaction — do them after it commits, or record a domain event in the outbox and handle the side effect in a subscriber (`DomainEventBus`). Event payloads hold ids only: never passwords, OTPs, tokens or PII.

## Use Case Naming

| Type    | Pattern                             | Example                      |
| ------- | ----------------------------------- | ---------------------------- |
| Create  | `create-<entity>.usecase.ts`        | `create-user.usecase.ts`     |
| Get     | `get-<entity>-by-id.usecase.ts`     | `get-user-by-id.usecase.ts`  |
| List    | `list-<entities>.usecase.ts`        | `list-users.usecase.ts`      |
| Update  | `update-<entity>.usecase.ts`        | `update-user.usecase.ts`     |
| Delete  | `delete-<entity>.usecase.ts`        | `delete-user.usecase.ts`     |
| Action  | `<verb>-<resource>.usecase.ts`      | `change-password.usecase.ts` |
| Class   | `<Action><Resource>UseCase` (file `.usecase.ts`)         | `CreateUserUseCase`, `GetUserByIdUseCase` |

## Best Practices

1. **Single Responsibility** - One use case per action.
2. **No HTTP** - Use cases know nothing about HTTP.
3. **Dependencies** - Inject ports with `@Inject(TOKEN)`; an interface alone cannot be injected.
4. **Strict Entity Construction** - Use the Constructor-Based Immutable Pattern (`new Entity(...)`) with Value Objects; do NOT use static factories like `Entity.create()`.
5. **IDs** - Generate Snowflake ids with `nextSnowflakeId()` in the use case.
6. **Return Entities** - Return Domain Entities (or result types); mappers run in the controller.
7. **Error Handling** - Throw `DomainError` subclasses; never HTTP errors.
8. **No use case → use case calls** - Share logic through the entity / value objects or a port + adapter (e.g. `SESSION_TOKENS_PORT`, `OTP_PORT`). Never through a helper service.

## Do's and Don'ts

| Do                                 | Don't                                         |
| ---------------------------------- | --------------------------------------------- |
| ✅ Use descriptive names           | ❌ Use generic names like `process`           |
| ✅ Keep it focused (single action) | ❌ Mix multiple operations                    |
| ✅ Use `new Entity(...)` directly  | ❌ Use `Entity.create(...)` static factories  |
| ✅ Generate ids with `nextSnowflakeId()` | ❌ Rely on DB-generated ids             |
| ✅ Delegate state changes to the Entity | ❌ Modify entity properties directly     |
| ✅ Return Domain Entities          | ❌ Return Response DTOs                       |
| ✅ Inject ports via tokens         | ❌ Inject concrete implementations or Prisma  |
| ✅ Throw domain errors             | ❌ Throw HTTP errors                          |
| ✅ Use the UoW for multi-write     | ❌ Make multiple DB writes without transaction |
| ✅ Log important actions           | ❌ Log passwords, OTPs or tokens              |

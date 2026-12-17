---
name: service
description: Service patterns - application services for NestJS Clean Architecture
---

# Service Pattern

Services are the application facade the controller talks to: they receive Commands/Queries and run use cases.

## Flow: Controller → Service → UseCase

```
Controller
    ↓  Command / Query
Service (thin facade, one use case per method)
    ↓
UseCase → Repository Port
```

## Service with Command Pattern

```typescript
// application/services/auth.service.ts
@Injectable()
export class AuthService {
  constructor(
    private readonly registerUserUseCase: RegisterUserUseCase,
    private readonly signInUseCase: SignInUseCase,
  ) {}

  async signUp(command: RegisterUserCommand): Promise<User> {
    // Execute the use case with the command built by the controller
    return this.registerUserUseCase.execute(command);
  }

  async signIn(command: SignInCommand): Promise<SignInResult> {   // { user, tokens }
    return this.signInUseCase.execute(command);
  }
}
```

## Service with Use Cases

```typescript
// application/services/users.service.ts
@Injectable()
export class UsersService {
  constructor(
    private readonly createUserUseCase: CreateUserUseCase,
    private readonly getUserByIdUseCase: GetUserByIdUseCase,
    private readonly listUsersUseCase: ListUsersUseCase,
    private readonly updateUserUseCase: UpdateUserUseCase,
    private readonly deleteUserUseCase: DeleteUserUseCase,
  ) {}

  async create(command: CreateUserCommand): Promise<User> {
    return this.createUserUseCase.execute(command);
  }

  async getById(query: GetUserByIdQuery): Promise<User> {
    return this.getUserByIdUseCase.execute(query);
  }

  async list(query: ListUsersQuery): Promise<{ data: User[]; total: number }> {
    return this.listUsersUseCase.execute(query);
  }

  async update(command: UpdateUserCommand): Promise<User> {
    return this.updateUserUseCase.execute(command);
  }

  async delete(command: DeleteUserCommand): Promise<void> {
    return this.deleteUserUseCase.execute(command);
  }
}
```

## Services Are Facades Only

An application service contains **no logic**: every method builds nothing, decides nothing, and calls exactly **one** use case. All behaviour lives in use cases, the domain, or adapters.

Use cases never call use cases, so logic shared by several use cases goes to:

1. **The entity / a value object** when it is a pure rule (`user.isLocked()`, `user.markAsVerified()`).
2. **A port + infrastructure adapter** when it involves I/O or technical work. Use cases inject the port by token; the adapter owns the details:
   - `SessionTokensPort` → `SessionTokensAdapter` (sid/jti, allowlist, session index, JWT signing)
   - `OtpPort` → `OtpAdapter` (generate/store/email, constant-time single-use consume, lockout counting)
   - `UserActivityPort` → `UserActivityAdapter` (best-effort "last seen", batch flush primitives)

❌ Never create a "shared application service" with logic (`UserService`, `OtpService`, `CommonAuthService`, `*Helper`): logic piles up there with no owner and use cases stop being the single place for an action's rules.

Logic used by a single use case stays inside that use case (private methods are fine).

## Service Naming

| Pattern                       | Example                                          |
| ----------------------------- | ------------------------------------------------ |
| `<Domain>Service` (facade)    | `UsersService`, `AuthService`, `OrdersService`  |
| File: `<name>.service.ts`     | `users.service.ts`                               |

## Use Case vs Repository

Services **always** call a use case — even simple CRUD (`GetUserByIdUseCase`). This keeps one place per action for rules, authorization filters and soft-delete handling. Services never inject repository ports.

## Best Practices

1. **Thin Services** - One use case call per method; no `if`, no repository, no Prisma.
2. **No HTTP** - Services don't know about HTTP (`Request`, `Response`, DTO classes, `HttpException`).
3. **Accept Commands/Queries** - Built by the controller with `fromInput()`.
4. **Return Entities or result types** - Domain entities (or `{ user, tokens }`-style results); the controller maps them.
5. **Single Responsibility** - One domain per facade service.
6. **No use case → use case calls** - Share logic through the entity / value objects or a port + adapter.

## Do's and Don'ts

| Do                                         | Don't                                |
| ------------------------------------------ | ------------------------------------ |
| ✅ Delegate to use cases                   | ❌ Implement business logic directly |
| ✅ Keep services thin                      | ❌ Make services do everything       |
| ✅ Accept Commands/Queries                 | ❌ Accept HTTP DTOs directly         |
| ✅ Return Domain Entities                  | ❌ Return Response DTOs              |
| ✅ Inject use cases only                   | ❌ Inject repositories, ports, or controllers |
| ✅ Shared logic in domain or port+adapter  | ❌ "Helper" services with logic used by use cases |
| ✅ One domain per service                  | ❌ Mix multiple domains              |
| ✅ Use events for side effects             | ❌ Call external services directly   |
| ✅ Let domain errors propagate             | ❌ Throw or handle HTTP errors       |

---
name: service
description: Service patterns - application services for NestJS Clean Architecture
---

# Service Pattern

Services orchestrate use cases and repositories - business logic layer.

## Flow: Controller → Service → UseCase/Repository

```
Controller
    ↓
Service (orchestrate use cases or direct repository)
    ↓
UseCase / Repository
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

  async signup(command: RegisterUserCommand): Promise<User> {
    // Execute use case with the command provided by the controller
    return this.registerUserUseCase.execute(command);
  }

  async signIn(command: SignInCommand): Promise<User> {
    return this.signInUseCase.execute(command);
  }
}
```

## Service with Use Cases

```typescript
// application/services/user.service.ts
@Injectable()
export class UserService {
  constructor(
    private readonly createUserUseCase: CreateUserUseCase,
    private readonly getUserByIdUseCase: GetUserByIdUseCase,
    private readonly listUsersUseCase: ListUsersUseCase,
    private readonly updateUserUseCase: UpdateUserUseCase,
    private readonly deleteUserUseCase: DeleteUserUseCase
  ) {}

  async createUser(command: CreateUserCommand): Promise<User> {
    return this.createUserUseCase.execute(command);
  }

  async getUserById(query: GetUserByIdQuery): Promise<User> {
    return this.getUserByIdUseCase.execute(query);
  }

  async listUsers(query: ListUsersQuery): Promise<PaginatedResponse<User>> {
    return this.listUsersUseCase.execute(query);
  }

  async updateUser(command: UpdateUserCommand): Promise<User> {
    return this.updateUserUseCase.execute(command);
  }

  async deleteUser(command: DeleteUserCommand): Promise<void> {
    return this.deleteUserUseCase.execute(command);
  }
}
```

## Service Naming

| Pattern           | Example                                         |
| ----------------- | ----------------------------------------------- |
| `<Domain>Service` | `UserService`, `ProductService`, `OrderService` |

## When to Use Use Cases vs Direct Repository

| Scenario                    | Approach                        |
| --------------------------- | ------------------------------- |
| Complex business logic      | Service → UseCase               |
| Multiple steps/transactions | UseCase                         |
| Simple CRUD                 | Service → Repository            |
| Event publishing            | Service → Repository → EventBus |

## Best Practices

1. **Thin Services** - Delegate to use cases for complex logic
2. **No HTTP** - Services don't know about HTTP
3. **Accept Commands/Queries** - Services should receive Command/Query objects, not HTTP DTOs
4. **Return Entities** - Services return Domain Entities (which Controllers then map to DTOs)
5. **Single Responsibility** - One domain per service

## Do's and Don'ts

| Do                                         | Don't                                |
| ------------------------------------------ | ------------------------------------ |
| ✅ Delegate to use cases for complex logic | ❌ Implement business logic directly |
| ✅ Keep services thin                      | ❌ Make services do everything       |
| ✅ Accept Commands/Queries                 | ❌ Accept HTTP DTOs directly         |
| ✅ Return Domain Entities                  | ❌ Return Response DTOs              |
| ✅ Inject use cases or repositories        | ❌ Inject controllers                |
| ✅ One domain per service                  | ❌ Mix multiple domains              |
| ✅ Use events for side effects             | ❌ Call external services directly   |
| ✅ Handle errors with domain errors        | ❌ Handle HTTP errors                |

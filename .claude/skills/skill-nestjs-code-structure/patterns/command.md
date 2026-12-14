---
name: command
description: Command patterns - CQRS commands for NestJS Clean Architecture
---

# Command Pattern

Commands represent write operations - intent to perform an action. Read operations use the same shape and are named `...Query`.

## Location
Commands **MUST** reside in the **Application Layer**:
`src/modules/{module-name}/application/commands/{action}.command.ts`

## Purpose

- **Decoupling**: Separates the Application Layer (Use Cases) from the Interface Layer (HTTP Controllers/DTOs). Use Cases depend on Commands, not on Express/NestJS request objects or DTO classes.
- **Encapsulation of Intent**: Groups all data required for a specific action into a single, cohesive, immutable object.
- **Context Injection**: Merges explicit user input (from DTOs) with implicit context (like `actorId` from the auth token) before passing it to the business logic.
- **Immutability**: Once created, a command's data cannot be changed, ensuring predictable behavior throughout the execution flow.

### Practical Example

**❌ BAD: Without Command Pattern (Coupled & Leaky)**
```typescript
// 1. Controller passes raw HTTP Request into the Service
@Post('users')
async create(@Req() req: Request, @Body() dto: CreateUserDto) {
  return this.usersService.create(req, dto); // 🔴 Bad: Sending HTTP Request deep into business logic
}

// 2. Service/UseCase is coupled to HTTP
async create(req: Request, dto: CreateUserDto) {
  // 🔴 Bad: business logic extracts data from an Express object.
  // It cannot be called from a Cron Job, CLI, queue consumer or WebSocket.
  const actorId = req.user?.id;
  const user = await this.repo.save({ ...dto, createdBy: actorId });
}
```

**✅ GOOD: With Command Pattern (Decoupled & Pure)**
```typescript
// 1. Controller handles HTTP, then creates a pure Command
@Post('users')
async create(@Body() dto: CreateUserDto, @CurrentUser() actor: AuthUser) {
  // 🟢 Good: all HTTP context is extracted here and packaged into a pure object
  const command = CreateUserCommand.fromInput(dto, actor.id);
  const user = await this.usersService.create(command);
  return UserMapper.toResponse(user);
}

// 2. Service/UseCase is completely pure
async create(command: CreateUserCommand): Promise<User> {
  // 🟢 Good: only knows plain TypeScript/domain types — runs from anywhere
}
```

## Flow

```
Controller (Command.fromInput) → Service → UseCase → Repository Port
```

## Command Structure

```typescript
// application/types/user-inputs.type.ts — the input contract (DTO satisfies it structurally)
export interface CreateUserInput {
  email: string;
  firstName?: string;
  lastName?: string;
}

// application/commands/create-user.command.ts
import type { CreateUserInput } from '../types/user-inputs.type';

export class CreateUserCommand {
  private constructor(
    public readonly email: string,
    public readonly firstName: string | null,
    public readonly lastName: string | null,
    public readonly actorId: bigint,
  ) {}

  static fromInput(input: CreateUserInput, actorId: bigint): CreateUserCommand {
    return new CreateUserCommand(
      input.email.trim().toLowerCase(),
      input.firstName ?? null,
      input.lastName ?? null,
      actorId,
    );
  }
}
```

> The command imports an **application input type**, never the DTO class from `interface/` — the application layer must not depend on the interface layer. The DTO satisfies the input type structurally, so the controller can pass it directly.

## Implementation Flow

```typescript
// 1. In Controller - Creating command from DTO + context
const command = CreateUserCommand.fromInput(dto, actor.id);
const user = await this.usersService.create(command);
return UserMapper.toResponse(user);

// 2. In Service - Executing command via Use Case
@Injectable()
export class UsersService {
  constructor(private readonly createUserUseCase: CreateUserUseCase) {}

  async create(command: CreateUserCommand): Promise<User> {
    return this.createUserUseCase.execute(command);
  }
}
```

## Command Naming

| Pattern                                 | Example                                      |
| --------------------------------------- | -------------------------------------------- |
| Write: `<Action><Entity>Command`        | `CreateUserCommand`, `ChangePasswordCommand` |
| Read: `<Get/List><Entity>Query`         | `GetUserByIdQuery`, `ListUsersQuery`         |
| Factory: `static fromInput(input, ...context)` | `ChangePasswordCommand.fromInput(dto, actor.id)` |
| File: `<action>.command.ts` / `<action>.query.ts` | `create-user.command.ts`           |

## Do's and Don'ts

| Do                                   | Don't                                   |
| ------------------------------------ | --------------------------------------- |
| ✅ Use readonly properties           | ❌ Make properties mutable              |
| ✅ `private constructor` + `fromInput()` | ❌ Put logic in the constructor / `new XCommand()` at call sites |
| ✅ Type input with application types | ❌ Import DTO classes from `interface/` |
| ✅ Keep commands simple              | ❌ Add business logic                   |
| ✅ One command per flow              | ❌ Boolean flags that switch behaviour  |
| ✅ Use meaningful names              | ❌ Use generic names                    |

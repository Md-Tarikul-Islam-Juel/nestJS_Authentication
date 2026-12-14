---
name: command
description: Command patterns - immutable use-case inputs for NestJS Clean Architecture
---

# Command Pattern

A command carries the data for **one use-case call**: the intent to perform an action.

## Location
Commands **MUST** reside in the **Application Layer**:
`src/modules/{module}/application/commands/{action}.command.ts`

## Purpose

- **Decoupling**: Use cases depend on commands, not on HTTP DTOs or Express `Request` objects. The same use case can run from a controller, a cron job, a queue consumer or a CLI.
- **Encapsulation of Intent**: Groups everything one action needs into one cohesive, immutable object.
- **Context Injection**: Merges explicit input (the validated DTO) with implicit context (`userId` from the access token) before the business logic runs.
- **Immutability**: `readonly` fields + private constructor, so a command cannot be changed or built in an invalid shape.

### Practical Example

**❌ BAD: Without Command Pattern (Coupled & Leaky)**
```typescript
// Service receives the HTTP request and digs data out of it
async changePassword(req: Request & {user: TokenPayload}, dto: ChangePasswordDto) {
  const userId = req.user.id; // 🔴 business layer now depends on Express
  // ...cannot be reused from a job or CLI
}
```

**✅ GOOD: With Command Pattern (Decoupled & Pure)**
```typescript
// Service builds a pure command from input + context, then runs the use case
async changePassword(input: ChangePasswordInput, user: AuthUser): Promise<PasswordUpdatedResult> {
  const command = ChangePasswordCommand.fromInput(input, user.id);
  return this.changePasswordUseCase.execute(command);
}
```

## Flow

```
Controller (DTO + @CurrentUser) → Service (Command.fromInput) → UseCase.execute(command)
```

## Command Structure

```typescript
// application/commands/change-password.command.ts
import type {ChangePasswordInput} from '../types/auth-inputs.type';

/** A logged-in user changes their own password. */
export class ChangePasswordCommand {
  private constructor(
    readonly userId: number,
    readonly currentPassword: string,
    readonly newPassword: string
  ) {}

  static fromInput(input: ChangePasswordInput, userId: number): ChangePasswordCommand {
    return new ChangePasswordCommand(userId, input.oldPassword, input.newPassword);
  }
}
```

The input type lives in `application/types/auth-inputs.type.ts`; the request DTO satisfies it structurally, so commands never import interface code.

## Factory Naming

| Source of the data                  | Factory                 | Example                                  |
| ----------------------------------- | ----------------------- | ---------------------------------------- |
| Request input (+ optional context)  | `fromInput(input, ...)` | `ChangePasswordCommand.fromInput(dto, user.id)` |
| Token payload only                  | `fromRequest(user)`     | `RefreshTokenCommand.fromRequest(user)`  |
| OAuth provider profile              | `fromUser(profile)`     | `OAuthSignInCommand.fromUser(oAuthUser)` |
| A single id                         | `forUser(userId)`       | `LogoutAllDevicesCommand.forUser(user.id)` |

## Command Naming

| Pattern                   | Example                                       |
| ------------------------- | --------------------------------------------- |
| `<Action><Entity>Command` | `RegisterUserCommand`, `ChangePasswordCommand` |
| File: `<action>.command.ts` | `change-password.command.ts`                |

## One flow, one command
If two flows need different required fields, make two commands instead of a boolean flag. Example: `ChangePasswordCommand` (current password required) and `ResetPasswordCommand` (OTP required) instead of one command with `isForgetPassword`.

## Do's and Don'ts

| Do                                   | Don't                                   |
| ------------------------------------ | --------------------------------------- |
| ✅ `private constructor` + factory   | ❌ Public constructors / `new XCommand()` outside the class |
| ✅ `readonly` fields                 | ❌ Mutable fields                       |
| ✅ Required fields typed as required | ❌ Defaults like `newPassword = ''`     |
| ✅ Keep commands as plain data       | ❌ Validation or business logic in commands |
| ✅ Separate commands per flow        | ❌ Boolean flags that switch behaviour  |

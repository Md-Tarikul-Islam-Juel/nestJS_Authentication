---
name: command
description: Command patterns - CQRS commands for NestJS Clean Architecture
---

# Command Pattern

Commands represent write operations - intent to perform an action.

## Location
Commands **MUST** strictly reside in the **Application Layer**:
`src/modules/{module-name}/application/commands/`

## Purpose

- **Decoupling**: Separates the Application Layer (Use Cases) from the Presentation Layer (HTTP Controllers/DTOs). Use Cases depend on Commands, not on Express/NestJS specific request objects.
- **Encapsulation of Intent**: Groups all data required for a specific action into a single, cohesive, and immutable object.
- **Context Injection**: Allows merging explicit user input (from DTOs) with implicit context (like `userId` from auth tokens or `isForgetPassword` flags) before passing it to the business logic.
- **Immutability**: Once created, a command's data cannot be changed, ensuring predictable behavior throughout the execution flow.

### Practical Example

**❌ BAD: Without Command Pattern (Coupled & Leaky)**
```typescript
// 1. Controller passes raw HTTP Request into the Service
@Post('signup')
async signup(@Req() req: Request, @Body() dto: SignupDto) {
  return this.authService.signup(req, dto); // 🔴 Bad: Sending HTTP Request deep into business logic
}

// 2. Service/UseCase is coupled to HTTP
async signup(req: Request, dto: SignupDto) {
  // 🔴 Bad: Service has to extract data from an Express HTTP object!
  // What if we want to call this from a Cron Job, CLI, or WebSocket? We can't!
  const ipAddress = req.ip; 
  const currentUserId = req.user?.id;
  
  // Business logic is tightly coupled to external API contracts
  const user = await this.repo.create({ ...dto, ipAddress, createdBy: currentUserId });
}
```

**✅ GOOD: With Command Pattern (Decoupled & Pure)**
```typescript
// 1. Controller handles HTTP, then creates a pure Command
@Post('signup')
async signup(@Req() req: Request, @Body() dto: SignupDto) {
  // 🟢 Good: All HTTP context is extracted here and packaged into a pure Object
  const command = RegisterUserCommand.from(dto, req.ip, req.user?.id);
  return this.authService.signup(command);
}

// 2. Service/UseCase is completely pure
async signup(command: RegisterUserCommand) {
  // 🟢 Good: Only knows about pure TypeScript domain objects. 
  // This can now be safely executed from anywhere (Cron, CLI, WebSockets) with zero HTTP coupling!
}
```

## Flow

```
Controller (Creates Command) → Service → UseCase → Repository
```

## Command Structure

```typescript
// application/commands/register-user.command.ts
import type { SignupDto } from '../../interface/dto/request/auth-request.dto';

export class RegisterUserCommand {
  constructor(
    public readonly email: string,
    public readonly password: string,
    public readonly ipAddress?: string,
    public readonly createdBy?: string,
    public readonly firstName?: string,
    public readonly lastName?: string,
    public readonly mfaEnabled?: boolean
  ) {}

  static from(dto: SignupDto, ipAddress?: string, createdBy?: string): RegisterUserCommand {
    return new RegisterUserCommand(
      dto.email,
      dto.password,
      ipAddress,
      createdBy,
      dto.firstName,
      dto.lastName,
      dto.mfaEnabled
    );
  }
}
```

## Implementation Flow

```typescript
// 1. In Controller - Creating command from DTO
@Post('signup')
async signup(@Req() req: Request, @Body() dto: SignupDto): Promise<SignupResponse> {
  const command = RegisterUserCommand.from(dto, req.ip, req.user?.id);
  return this.authService.signup(command);
}

// 2. In Service - Executing command via Use Case
@Injectable()
export class AuthService {
  constructor(private readonly registerUserUseCase: RegisterUserUseCase) {}

  async signup(command: RegisterUserCommand): Promise<SignupResponse> {
    // The Service simply orchestrates passing the pure command to the Use Case
    return this.registerUserUseCase.execute(command);
  }
}
```

## Command Naming

| Pattern                   | Example                                      |
| ------------------------- | -------------------------------------------- |
| `<Action><Entity>Command` | `CreateUserCommand`, `ChangePasswordCommand` |


## Do's and Don'ts

| Do                         | Don't                       |
| -------------------------- | --------------------------- |
| ✅ Use readonly properties | ❌ Make properties mutable  |
| ✅ Use factory methods     | ❌ Put logic in constructor |
| ✅ Keep commands simple    | ❌ Add business logic       |
| ✅ Use meaningful names    | ❌ Use generic names        |

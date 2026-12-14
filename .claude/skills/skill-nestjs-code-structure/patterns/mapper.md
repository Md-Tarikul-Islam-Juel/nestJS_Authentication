---
name: mapper
description: Mapper patterns - entity to DTO/Prisma mapping for NestJS Clean Architecture
---

# Mapper Pattern

Mappers convert between different representations - entities, DTOs, database models.

## Location
Mappers **MUST** strictly reside in the **Application Layer**:
`src/modules/{module-name}/application/mappers/`

## Purpose

Mappers centralize the logic for transforming data across architectural boundaries. This ensures that Domain logic, Database structure, and API contracts remain strictly decoupled.

| From         | To           | Usage                      |
| ------------ | ------------ | -------------------------- |
| Entity       | Response DTO | UseCase returns to Service |
| Request DTO  | Entity       | Service creates entity     |
| Entity       | Prisma Model | Repository saves to DB     |
| Prisma Model | Entity       | Repository reads from DB   |

### Why this approach?
- **Flexible Inputs (`MapperInput`)**: By accepting either a rich Domain `Entity` or a raw database model (`MapperInput`), we avoid the performance overhead of instantiating full domain objects just to format a read-only response.
- **Safe Type Conversion**: Mappers provide a single place to safely handle tricky type conversions (e.g., converting Prisma's `BigInt` to a `string` for JSON serialization in DTOs).
- **Value Object Handling**: Centralizes the extraction of raw primitive values from Domain Value Objects (e.g., `email.getValue()`).

### Practical Example

**❌ BAD: Without Mapper (Duplication & Leaks)**
```typescript
// Controller has to manually map, repeating logic across endpoints
const user = await this.useCase.execute(command);
return {
  id: String(user.id), // If you forget String(), BigInt throws JSON errors!
  email: user.email.getValue(), // Extracting from Value Object is tedious
  firstName: user.firstName,
  // DANGER: We forgot to remove the password hash, so it leaked to the client!
};
```

**✅ GOOD: With Mapper (Safe & Centralized)**
```typescript
// Controller simply passes the entity to the centralized mapper
const user = await this.useCase.execute(command);
// Guarantees type safety, safe BigInt conversion, and strips sensitive data
return UserMapper.toSignInResponse(user); 
```

## Implementation Flow

```typescript
// 1. In Service - Returning pure Entity
@Injectable()
export class AuthService {
  async signup(command: RegisterUserCommand): Promise<User> {
    // Service purely focuses on business logic and returns the internal Domain Entity.
    // It does NOT know or care about how this data is formatted for the outside world.
    return this.registerUserUseCase.execute(command);
  }
}

// 2. In Controller - Mapping Entity to Response DTO
@Post('signup')
async signup(@Body() dto: SignupDto): Promise<SignupResponseUserDto> {
  const command = RegisterUserCommand.fromDto(dto);
  
  // Controller receives the pure Entity from the Service
  const user = await this.authService.signup(command);
  
  // Controller uses the Mapper to translate the internal Entity into a safe external Response DTO
  return UserMapper.toSignupResponse(user);
}
```

## Mapper Example

```typescript
// application/mappers/user.mapper.ts
import { User } from '../../domain/entities/user.entity';
import type {
  SignInResponseUserDto,
  SignupResponseUserDto,
} from '../../interface/dto/response/auth-response.dto';

// Define an input type to allow mapping from both Domain Entities and raw Database/Prisma models
export type UserMapperInput = {
  id: number | bigint;
  email: string;
  firstName?: string | null;
  lastName?: string | null;
  createdAt?: Date;
};

export class UserMapper {
  static toSignInResponse(user: User | UserMapperInput): SignInResponseUserDto {
    // Handle both domain entity value objects and raw primitive values
    const email = user instanceof User ? user.email.getValue() : user.email;
    
    // Safely handle BigInt conversions to string for DTOs
    const id = typeof user.id === 'bigint' ? user.id.toString() : String(user.id);

    return {
      id,
      email,
      firstName: (user.firstName ?? '') || '',
      lastName: (user.lastName ?? '') || '',
    };
  }

  static toSignupResponse(user: User | UserMapperInput): SignupResponseUserDto {
    const email = user instanceof User ? user.email.getValue() : user.email;
    const id = typeof user.id === 'bigint' ? user.id.toString() : String(user.id);

    return {
      id,
      email,
      firstName: (user.firstName ?? '') || '',
      lastName: (user.lastName ?? '') || '',
      createdAt: user.createdAt,
    };
  }
}
```

## Mapper Methods

| Method             | Purpose                               |
| ------------------ | ------------------------------------- |
| `to<Action>Response()` | Entity/Raw Input → Action Specific Response DTO |
| `toResponse()`     | Entity/Raw Input → General Response DTO |
| `toPrismaCreate()` | Entity → Prisma create input          |
| `toPrismaUpdate()` | Entity → Prisma update input          |
| `toDomain()`       | Prisma model → Entity                 |
| `toListResponse()` | List of entities → Paginated response |

## Mapper Naming

| Pattern          | Example                     |
| ---------------- | --------------------------- |
| `<Entity>Mapper` | `UserMapper`, `OrderMapper` |

## Best Practices

1. **Static Methods** - Use static methods, no need to inject
2. **Flexible Inputs** - Use a `<Entity>MapperInput` type to allow mapping from both rich Domain Entities and plain raw models
3. **Handle Value Objects** - Check instances (e.g. `instanceof User`) to correctly extract values from value objects vs raw properties
4. **Single Responsibility** - One mapper per entity
5. **No Business Logic** - Pure data transformation only

## Do's and Don'ts

| Do                       | Don't                            |
| ------------------------ | -------------------------------- |
| ✅ Use static methods    | ❌ Make mapper injectable        |
| ✅ Keep it simple        | ❌ Add business logic            |
| ✅ Handle null/undefined | ❌ Throw errors for missing data |
| ✅ Use consistent naming | ❌ Mix naming conventions        |

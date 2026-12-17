---
name: mapper
description: Mapper patterns - entity to DTO/Prisma mapping for NestJS Clean Architecture
---

# Mapper Pattern

Mappers convert between different representations - entities, response DTOs, database models.

## Location

| Mapper | Folder | Converts |
| ------ | ------ | -------- |
| Response mapper | `src/modules/{module}/application/mappers/{entity}.mapper.ts` | Entity → Response DTO shape |
| Persistence mapper | `src/modules/{module}/infrastructure/prisma/{entity}.prisma.mapper.ts` | Prisma model ↔ Entity |

## Purpose

Mappers centralize the logic for transforming data across architectural boundaries. This keeps Domain logic, Database structure, and API contracts strictly decoupled.

| From         | To           | Where                                   |
| ------------ | ------------ | --------------------------------------- |
| Entity       | Response DTO | Controller (`UserMapper.toResponse`)    |
| Entity       | Prisma data  | Repository adapter (`UserPrismaMapper.toPersistence`) |
| Prisma model | Entity       | Repository adapter (`UserPrismaMapper.toDomain`) |

### Why this approach?
- **Flexible Inputs (`MapperInput`)**: Accepting either a Domain `Entity` or a plain read model avoids building full domain objects just to format a read-only response.
- **Safe Type Conversion**: One place for tricky conversions (e.g., `bigint` id → `string` for JSON).
- **Value Object Handling**: Centralizes extraction of raw values from Value Objects (e.g., `email.getValue()`).
- **No Leaks**: Fields are whitelisted, so password hashes and internal state never reach the client.

### Practical Example

**❌ BAD: Without Mapper (Duplication & Leaks)**
```typescript
const user = await this.usersService.getById(query);
return {
  id: user.id,                  // 🔴 bigint → JSON.stringify throws
  email: user.email.getValue(),
  ...user,                      // 🔴 DANGER: leaks the password hash
};
```

**✅ GOOD: With Mapper (Safe & Centralized)**
```typescript
const user = await this.usersService.getById(query);
return UserMapper.toResponse(user); // type-safe, bigint → string, sensitive fields stripped
```

## Response Mapper Example

```typescript
// application/mappers/user.mapper.ts
import { User } from '../../domain/entities/user.entity';
import type { UserResult } from '../types/user-results.type';   // application type; the response DTO matches it

// Allows mapping from both Domain Entities and plain read models
export type UserMapperInput = {
  id: bigint;
  email: string;
  firstName?: string | null;
  lastName?: string | null;
  createdAt?: Date;
};

export class UserMapper {
  static toResponse(user: User | UserMapperInput): UserResult {
    // Handle both Value Objects (entity) and raw primitives (read model)
    const email = user instanceof User ? user.email.getValue() : user.email;

    return {
      id: user.id.toString(),          // Snowflake bigint → decimal string
      email,
      firstName: user.firstName ?? '',
      lastName: user.lastName ?? '',
      createdAt: user.createdAt?.toISOString(),
    };
  }

  static toResponseList(users: Array<User | UserMapperInput>): UserResult[] {
    return users.map((u) => UserMapper.toResponse(u));
  }
}
```

> The mapper returns an **application result type**. Response DTO classes in `interface/dto/response/` match that shape for Swagger; the application layer never imports from `interface/`.

## Persistence Mapper Example

```typescript
// infrastructure/prisma/user.prisma.mapper.ts — the only place with Prisma model types
export class UserPrismaMapper {
  static toDomain(row: PrismaUser): User {
    return new User({
      id: row.id,
      email: Email.create(row.email),
      password: Password.create(row.password),
      firstName: row.firstName,
      lastName: row.lastName,
      verified: row.verified,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
    });
  }

  static toPersistence(user: User): Prisma.UserUncheckedCreateInput {
    return {
      id: user.id,
      email: user.email.getValue(),
      password: user.getPassword().getHash(),
      firstName: user.firstName,
      lastName: user.lastName,
      verified: user.verified,
    };
  }
}
```

## Mapper Methods

| Method                 | Purpose                                 |
| ---------------------- | --------------------------------------- |
| `to<Action>Response()` | Entity/Input → action-specific response |
| `toResponse()`         | Entity/Input → general response         |
| `toResponseList()`     | Entities → list of responses            |
| `toPersistence()`      | Entity → Prisma create/update data      |
| `toDomain()`           | Prisma model → Entity                   |

## Mapper Naming

| Pattern                | Example                       |
| ---------------------- | ----------------------------- |
| `<Entity>Mapper`       | `UserMapper`, `OrderMapper`   |
| `<Entity>PrismaMapper` | `UserPrismaMapper`            |

## Best Practices

1. **Static Methods** - No need to inject.
2. **Flexible Inputs** - `<Entity>MapperInput` to map both rich entities and plain read models.
3. **Handle Value Objects** - `instanceof User` to extract values from value objects vs raw properties.
4. **Whitelist Fields** - List every output field; never spread an entity or row.
5. **Single Responsibility** - One response mapper and one persistence mapper per entity.
6. **No Business Logic** - Pure data transformation only.

## Do's and Don'ts

| Do                       | Don't                            |
| ------------------------ | -------------------------------- |
| ✅ Use static methods    | ❌ Make mapper injectable        |
| ✅ Keep it simple        | ❌ Add business logic            |
| ✅ Handle null/undefined | ❌ Throw errors for missing data |
| ✅ Serialize bigint as string | ❌ Return raw `bigint` in JSON |
| ✅ Use consistent naming | ❌ Mix naming conventions        |

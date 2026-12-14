---
name: mapper
description: Mapper patterns - entity to response and Prisma to entity mapping for NestJS Clean Architecture
---

# Mapper Pattern

Mappers convert between representations so domain logic, database structure and API contracts stay decoupled.

## Location

| Mapper | Folder | Converts |
| ------ | ------ | -------- |
| Response mapper | `application/mappers/{entity}.mapper.ts` | Entity → response fields |
| Persistence mapper | `infrastructure/prisma/{entity}.prisma.mapper.ts` | Prisma row ↔ Entity (only place with Prisma types) |

## Purpose

| From         | To              | Where used                     |
| ------------ | --------------- | ------------------------------ |
| Entity       | Response fields | Use case builds its result     |
| Prisma row   | Entity          | Repository reads (`toDomain`)  |
| Entity       | Prisma data     | Repository writes (`toPersistence`) |

### Why this approach?
- **No leaks**: the response mapper whitelists public fields, so password hashes and security state can never reach a response or token.
- **Safe type conversion**: one place for conversions such as BigInt → `string`.
- **Value object handling**: one place that unwraps value objects (`email.getValue()`).

### Practical Example

**❌ BAD: Without Mapper (Duplication & Leaks)**
```typescript
return {...user, tokens};                 // 🔴 spreads password hash, lock state, logoutPin...
```

**✅ GOOD: With Mapper (Safe & Centralized)**
```typescript
return {success: true, message, tokens, data: {user: UserMapper.toSignInResponse(user)}};
```

## Response Mapper

```typescript
// application/mappers/user.mapper.ts
/** User entity → API response shape. Only public profile fields; never the password or security state. */
export class UserMapper {
  static toSignInResponse(user: User): AuthUserResult {
    return {
      id: user.id,
      email: user.email.getValue(),
      firstName: user.firstName ?? '',
      lastName: user.lastName ?? ''
    };
  }

  static toSignupResponse(user: User): AuthUserResult {
    return {...UserMapper.toSignInResponse(user), createdAt: user.createdAt};
  }
}
```

**Flexible inputs:** if a read path must map raw rows without building entities, add a `<Entity>MapperInput` type and accept `User | UserMapperInput` (use `instanceof User` to unwrap value objects). The auth module maps entities only, so it has no input type today.

## Persistence Mapper

```typescript
// infrastructure/prisma/user.prisma.mapper.ts
export class UserPrismaMapper {
  static toDomain(row: PrismaUser): User {
    return User.restore({
      id: row.id,
      email: Email.create(row.email),
      password: Password.create(row.password),
      firstName: row.firstName,
      // ...every persisted field
      createdAt: row.createdAt,
      updatedAt: row.updatedAt
    });
  }

  static toPersistence(user: User): Partial<PrismaUser> {
    return {id: user.id, email: user.email.getValue(), password: user.getPassword().getHashedValue() /* ... */};
  }
}
```

## Mapper Methods

| Method                   | Purpose                                  |
| ------------------------ | ---------------------------------------- |
| `to<Action>Response()`   | Entity → action-specific response fields |
| `toResponse()`           | Entity → general response fields         |
| `toDomain()`             | Prisma row → Entity (`User.restore`)     |
| `toPersistence()`        | Entity → Prisma data                     |

## Mapper Naming

| Pattern                | Example            |
| ---------------------- | ------------------ |
| `<Entity>Mapper`       | `UserMapper`       |
| `<Entity>PrismaMapper` | `UserPrismaMapper` |

## Best Practices

1. **Static methods** - Mappers are not injectable.
2. **Whitelist fields** - List each response field; never spread an entity or row.
3. **Null-safe** - `?? ''` / `?? null` instead of throwing on missing data.
4. **Prisma types stay in infrastructure** - Only `*.prisma.mapper.ts` imports `@prisma/client` models.
5. **No business logic** - Pure data transformation.

## Do's and Don'ts

| Do                         | Don't                                  |
| -------------------------- | -------------------------------------- |
| ✅ Static methods          | ❌ Injectable mappers                  |
| ✅ Whitelist public fields | ❌ `{...entity}` into responses/tokens |
| ✅ Handle null/undefined   | ❌ Throw for missing optional data     |
| ✅ One mapper per entity   | ❌ Business rules in mappers           |

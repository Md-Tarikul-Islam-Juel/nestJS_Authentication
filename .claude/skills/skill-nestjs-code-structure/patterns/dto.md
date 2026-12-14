---
name: dto
description: DTO patterns - request validation and response contracts for NestJS Clean Architecture
---

# DTO Pattern

DTOs are the HTTP contract. Request DTOs validate input at the boundary; response DTOs document the output in Swagger.

## Location
- Request: `src/modules/{module}/interface/dto/request/{action}.request.dto.ts`
- Response: `src/modules/{module}/interface/dto/response/{resource}.response.dto.ts`

## Request DTO

```typescript
// interface/dto/request/create-user.request.dto.ts
export class CreateUserDto implements CreateUserInput {      // satisfies the application input type
  @ApiProperty({ example: 'user@example.com' })
  @IsEmail()
  @MaxLength(254)
  email!: string;

  @ApiProperty({ example: 'Jane', required: false })
  @IsOptional()
  @IsString()
  @MaxLength(50)
  firstName?: string;
}

// interface/dto/request/update-user.request.dto.ts
export class UpdateUserDto extends PartialType(CreateUserDto) {}   // PATCH: every field optional
```

## Query DTO

```typescript
// interface/dto/request/list-users.query.dto.ts
export class ListUsersQueryDto extends PaginationDto {
  @IsOptional()
  @IsString()
  @MaxLength(100)
  q?: string;                                  // full-text search

  @IsOptional()
  @Matches(/^(createdAt|email|id):(asc|desc)(,(createdAt|email|id):(asc|desc))*$/)
  sort?: string;                               // ?sort=createdAt:desc,id:desc (allowlisted fields)
}
```

## Response DTO

```typescript
// interface/dto/response/user.response.dto.ts
export class UserResponseDto {
  @ApiProperty({ example: '694455946444804097', description: 'Snowflake id as a decimal string' })
  id!: string;

  @ApiProperty({ example: 'user@example.com' })
  email!: string;

  @ApiProperty({ example: '2026-01-01T00:00:00.000Z' })
  createdAt!: string;
}
```

## Best Practices

1. **Validate every field** - class-validator on each property; every string has `@MaxLength`.
2. **Global pipe** - `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true })`.
3. **PATCH uses `PartialType`** - Never reuse the full create DTO for partial updates.
4. **Document everything** - `@ApiProperty({ example })` on every request and response field.
5. **IDs as strings** - Snowflake `bigint` ids are `string` in responses; route params go through `ParseSnowflakeIdPipe`.
6. **No secrets** - Response DTOs never contain password hashes, tokens (except token endpoints) or internal flags.
7. **Stay in `interface/`** - Application code uses input/result types, never DTO classes.

## Do's and Don'ts

| Do                                          | Don't                                    |
| ------------------------------------------- | ---------------------------------------- |
| ✅ `implements <Action>Input`               | ❌ Import DTO classes into use cases     |
| ✅ `@MaxLength` on every string             | ❌ Unbounded strings                     |
| ✅ Allowlist sortable/filterable fields     | ❌ Pass raw `sort`/`filter` into Prisma  |
| ✅ `PartialType` for PATCH                  | ❌ Over-post with the full DTO           |

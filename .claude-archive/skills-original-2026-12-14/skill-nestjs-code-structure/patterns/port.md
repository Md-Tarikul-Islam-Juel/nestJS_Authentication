---
name: port
description: Port patterns - repository interfaces for NestJS Clean Architecture
---

# Port Pattern

Ports are interfaces that define contracts for infrastructure implementations.

## Port Examples

```typescript
// domain/repositories/user.repository.port.ts
export interface UserRepositoryPort {
  create(user: User): Promise<User>;
  findById(id: bigint): Promise<User | null>;
  findByEmail(email: string): Promise<User | null>;
  findByCondition(where: Prisma.UserWhereInput): Promise<User[]>;
  update(id: bigint, user: Partial<User>): Promise<User>;
  delete(id: bigint): Promise<void>;
  count(where: Prisma.UserWhereInput): Promise<number>;
}

// domain/repositories/otp-cache.port.ts
export interface OtpCachePort {
  set(key: string, value: string, ttl: number): Promise<void>;
  get(key: string): Promise<string | null>;
  delete(key: string): Promise<void>;
  exists(key: string): Promise<boolean>;
}

// domain/repositories/jwt-service.port.ts
export interface JwtServicePort {
  generateAccessToken(payload: TokenPayload): string;
  generateRefreshToken(payload: TokenPayload): string;
  verifyAccessToken(token: string): TokenPayload;
  verifyRefreshToken(token: string): TokenPayload;
}

// domain/repositories/password-hasher.port.ts
export interface PasswordHasherPort {
  hash(password: string): Promise<string>;
  compare(password: string, hash: string): Promise<boolean>;
}
```

## Port Characteristics

| Characteristic     | Description                                     |
| ------------------ | ----------------------------------------------- |
| **Interface**      | TypeScript interface                            |
| **Domain Layer**   | Located in domain layer                         |
| **Implementation** | Implemented in infrastructure                   |
| **Dependency**     | Application depends on port, not implementation |

## Port Naming

| Pattern                        | Example                   |
| ------------------------------ | ------------------------- |
| `<Concept>.repository.port.ts` | `user.repository.port.ts` |
| `<Service>.port.ts`            | `otp-cache.port.ts`       |
| `<Technology>Service.port.ts`  | `jwt-service.port.ts`     |

## Implementation Flow

```
Domain (Port Interface)
    ↑
Application (UseCase) - depends on port
    ↑
Infrastructure (Implementation) - implements port
```

## Best Practices

1. **Interface First** - Define port before implementation
2. **Domain Layer** - Ports in domain, not infrastructure
3. **Dependency Inversion** - Application depends on abstraction

## Do's and Don'ts

| Do                        | Don't                    |
| ------------------------- | ------------------------ |
| ✅ Define in domain layer  | ❌ Put in infrastructure |
| ✅ Use simple methods     | ❌ Overcomplicate        |
| ✅ Return entities        | ❌ Return raw data       |
| ✅ Use TypeScript types   | ❌ Use any               |

---
name: port
description: Port patterns - domain interfaces and DI tokens for NestJS Clean Architecture
---

# Port Pattern

Ports are interfaces that define contracts for infrastructure implementations (adapters).

## Location & Pairing

| Piece    | Folder                                   | File                              | Name                    |
| -------- | ---------------------------------------- | --------------------------------- | ----------------------- |
| Port     | `domain/ports/`                          | `<concept>.port.ts`               | `<Concept>Port`         |
| Token    | `application/di-tokens.ts`               | —                                 | `<CONCEPT>_PORT` Symbol |
| Adapter  | `infrastructure/<technology>/`           | `<concept>.adapter.ts`            | `<Concept>Adapter`      |

Every port has a matching adapter with the **same concept name**: `user.repository.port.ts` ↔ `user.repository.adapter.ts`, `otp-cache.port.ts` ↔ `otp-cache.adapter.ts`, `password-hasher.port.ts` ↔ `password-hasher.adapter.ts`.

## Port Examples

```typescript
// domain/ports/user.repository.port.ts
export interface UserRepositoryPort {
  create(user: User): Promise<User>;
  findById(id: bigint): Promise<User | null>;
  findByEmail(email: string): Promise<User | null>;
  findPaginated(filter: UserListFilter, page: PageRequest): Promise<{ data: User[]; total: number }>;
  update(user: User): Promise<User>;
  softDelete(id: bigint): Promise<void>;
  withTx(tx: TransactionHandle): UserRepositoryPort;
}

// domain/ports/otp-cache.port.ts
export interface OtpCachePort {
  store(email: string, otp: string, ttlSeconds: number): Promise<void>;
  get(email: string): Promise<string | null>;
  delete(email: string): Promise<void>;
}

// domain/ports/jwt-service.port.ts
export interface JwtServicePort {
  generateTokens(payload: TokenPayload): Promise<Tokens>;
  verifyAccessToken(token: string): Promise<TokenPayload>;
  verifyRefreshToken(token: string): Promise<TokenPayload>;
}

// domain/ports/password-hasher.port.ts
export interface PasswordHasherPort {
  hash(password: string): Promise<string>;
  compare(password: string, hash: string): Promise<boolean>;
}
```

`UserListFilter`, `PageRequest` and `TransactionHandle` are domain types (plain TypeScript) — never `Prisma.*` types.

## DI Tokens & Wiring

```typescript
// application/di-tokens.ts
export const USER_REPOSITORY_PORT = Symbol('UserRepositoryPort');
export const OTP_CACHE_PORT = Symbol('OtpCachePort');

// <module>.module.ts
providers: [
  { provide: USER_REPOSITORY_PORT, useClass: UserRepositoryAdapter },
  { provide: OTP_CACHE_PORT, useClass: OtpCacheAdapter },
]

// use case — interfaces don't exist at runtime, so always inject by token
constructor(@Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort) {}
```

## Port Characteristics

| Characteristic     | Description                                     |
| ------------------ | ----------------------------------------------- |
| **Interface**      | TypeScript interface of domain types only       |
| **Domain Layer**   | Located in `domain/ports/`                      |
| **Implementation** | Adapter in `infrastructure/`                    |
| **Dependency**     | Application depends on port, not implementation |

## Port Naming

| Pattern                         | Example                                         |
| ------------------------------- | ----------------------------------------------- |
| `<entity>.repository.port.ts`   | `user.repository.port.ts` → `UserRepositoryPort` |
| `<concept>.port.ts`             | `otp-cache.port.ts` → `OtpCachePort`            |
| `<technology>-service.port.ts`  | `jwt-service.port.ts` → `JwtServicePort`        |

## Implementation Flow

```
Domain (Port Interface)
    ↑
Application (UseCase) - depends on port (injected by token)
    ↑
Infrastructure (Adapter) - implements port
```

## Best Practices

1. **Interface First** - Define the port before the adapter.
2. **Domain Layer** - Ports in `domain/ports/`, never in infrastructure.
3. **Dependency Inversion** - Application depends on the abstraction, injected via a Symbol token.
4. **Domain Types Only** - No Prisma, Redis or SDK types in signatures.

## Do's and Don'ts

| Do                         | Don't                                  |
| -------------------------- | -------------------------------------- |
| ✅ Define in `domain/ports/` | ❌ Put in infrastructure             |
| ✅ Use simple methods      | ❌ Overcomplicate                      |
| ✅ Return entities         | ❌ Return raw data or Prisma rows      |
| ✅ Use domain types        | ❌ Use `any` or `Prisma.*WhereInput`   |
| ✅ Inject by Symbol token  | ❌ Inject the adapter class directly   |

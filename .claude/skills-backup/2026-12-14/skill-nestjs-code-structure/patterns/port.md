---
name: port
description: Port patterns - domain interfaces and DI tokens for NestJS Clean Architecture
---

# Port Pattern

Ports are interfaces that define what the application needs from the outside world (database, cache, JWT, mail). Infrastructure adapters implement them.

## Location
- Interface: `src/modules/{module}/domain/ports/{concept}.port.ts`
- DI token: `src/modules/{module}/application/di-tokens.ts`

## Port Examples

```typescript
// domain/ports/user.repository.port.ts
export interface UserRepositoryPort {
  findByEmailString(email: string): Promise<User | null>;
  findById(id: number): Promise<User | null>;
  save(user: User): Promise<User>;
  updatePassword(id: number, hashedPassword: string): Promise<User>;
  withTx(tx: TransactionHandle): UserRepositoryPort;
}

// domain/ports/otp-cache.port.ts
export interface OtpCachePort {
  store(email: string, otp: string, ttlSeconds: number): Promise<void>;
  get(email: string): Promise<string | null>;
  delete(email: string): Promise<void>;
}

// domain/ports/password-hasher.port.ts
export interface PasswordHasherPort {
  hash(password: string, saltRounds: number): Promise<string>;
  compare(plainPassword: string, hashedPassword: string): Promise<boolean>;
}
```

## DI Tokens

```typescript
// application/di-tokens.ts
export const USER_REPOSITORY_PORT = Symbol('UserRepositoryPort');
export const PASSWORD_HASHER_PORT = Symbol('PasswordHasherPort');
export {LOGGER_PORT} from '@common/observability/logger/di-tokens';   // cross-module ports live in common/
```

## Wiring

```typescript
// auth.module.ts
providers: [
  {provide: USER_REPOSITORY_PORT, useClass: UserRepositoryAdapter},
  {provide: PASSWORD_HASHER_PORT, useClass: PasswordHasherAdapter}
]

// use case
constructor(@Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort) {}
```

Import the interface with `import type`; the token is the runtime value Nest injects.

## Port Characteristics

| Characteristic     | Description                                              |
| ------------------ | -------------------------------------------------------- |
| **Interface**      | TypeScript interface of domain types only                |
| **Domain layer**   | Lives in `domain/ports/`                                 |
| **Implementation** | Adapter in `infrastructure/`                             |
| **Dependency**     | Application depends on the port, never on the adapter    |

## Port Naming

| Pattern                        | Example                                   |
| ------------------------------ | ----------------------------------------- |
| `<entity>.repository.port.ts`  | `user.repository.port.ts` → `UserRepositoryPort` |
| `<concept>.port.ts`            | `otp-cache.port.ts` → `OtpCachePort`      |
| Token `<CONCEPT>_PORT`         | `OTP_CACHE_PORT = Symbol('OtpCachePort')` |

## Do's and Don'ts

| Do                                   | Don't                                       |
| ------------------------------------ | ------------------------------------------- |
| ✅ Define in the domain layer        | ❌ Put interfaces in infrastructure         |
| ✅ Use domain types (`User`, `Email`) | ❌ Prisma or Redis types in the signature   |
| ✅ Inject by token                   | ❌ Inject the adapter class directly        |
| ✅ Small, focused methods            | ❌ `any`, or a generic "do everything" port |

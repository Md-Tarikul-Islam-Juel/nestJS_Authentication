---
name: entity
description: Entity patterns - rich immutable domain entities for NestJS Clean Architecture
---

# Entity Pattern

Entities are pure domain objects with identity and a lifecycle. They depend on nothing outside the domain (no Nest, no Prisma).

## Location
`src/modules/{module}/domain/entities/{entity}.entity.ts`

## Practical Example

**❌ BAD: Anemic Model & Scattered Logic**
```typescript
const user = await this.userRepository.findById(id);
if (user.accountLockedUntil && new Date() < user.accountLockedUntil) { /* rule copied into every use case */ }
user.verified = true;                      // 🔴 public setter, no rule protection
```

**✅ GOOD: Rich Immutable Entity**
```typescript
const user = await this.userRepository.findById(id);
if (user.isLocked()) throw new AccountLockedError(...);   // rule lives in the entity
const verifiedUser = user.markAsVerified();                // returns a new instance
```

## Props + Named Factories Pattern

The entity has many fields (16 for `User`), so it is built from a **props object** through named factories instead of a long positional constructor (swapped positional arguments would still compile).

```typescript
// domain/entities/user.entity.ts
/** Full persisted state of a user. */
export interface UserProps {
  id: number;
  email: Email;
  password: Password;
  firstName: string | null;
  verified: boolean;
  accountLockedUntil: Date | null;
  deletedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
  // ...remaining fields
}

/** Input for a brand-new user; everything else gets a default. */
export interface NewUserProps {
  email: Email;
  password: Password;            // already hashed
  verified: boolean;
  loginSource: string;
  firstName?: string | null;
  mfaEnabled?: boolean;
}

export class User {
  public readonly id: number;
  public readonly email: Email;
  private password: Password;                 // secret: private + getter
  public readonly verified: boolean;
  // ...remaining public readonly fields

  private constructor(props: UserProps) { /* assign every field */ }

  /** New, not-yet-persisted user (`id` 0 until the database assigns one). */
  static create(props: NewUserProps): User { /* apply defaults, then new User(...) */ }

  /** Rebuild from persisted state. Only the persistence mapper calls this. */
  static restore(props: UserProps): User { return new User(props); }

  // Behaviour that returns a new instance
  markAsVerified(): User { return this.with({verified: true}); }
  reRegister(changes: ReRegisterProps): User { /* update profile, clear soft delete */ }

  // Queries
  getPassword(): Password { return this.password; }
  isVerified(): boolean { return this.verified; }
  isLocked(): boolean { return !!this.accountLockedUntil && new Date() < this.accountLockedUntil; }
  isDeleted(): boolean { return this.deletedAt !== null; }

  private with(changes: Partial<UserProps>): User {
    return new User({...this.toProps(), ...changes});
  }
}
```

## Who builds entities

| Situation              | Call                                  | Caller                  |
| ---------------------- | ------------------------------------- | ----------------------- |
| New entity             | `User.create({...})`                  | Use case                |
| Loaded from database   | `User.restore({...})`                 | `UserPrismaMapper.toDomain` only |
| State change           | `user.markAsVerified()`, `user.reRegister(...)` | Use case      |

## Entity Naming

| Pattern               | Example          |
| --------------------- | ---------------- |
| `<resource>.entity.ts` | `user.entity.ts` |

## Best Practices

1. **Props object + named factories** - `create()` for new entities (applies defaults), `restore()` for persisted ones.
2. **Protect secrets** - `password` is `private` with `getPassword()`.
3. **Immutable transitions** - Behaviour methods return a new instance via a private `with()`.
4. **Rules in the entity** - `isLocked()`, `isVerified()`, `markAsVerified()`; use cases call them instead of re-implementing checks.
5. **Value objects for typed fields** - `Email`, `Password`, never raw strings for them.
6. **No framework imports** - Domain files import only other domain files.

## Do's and Don'ts

| Do                                      | Don't                                         |
| --------------------------------------- | --------------------------------------------- |
| ✅ `public readonly` for safe data      | ❌ Public setters (`user.verified = true`)     |
| ✅ Return new instances for changes     | ❌ Anemic entities with no behaviour           |
| ✅ Keep secrets private                 | ❌ Public `password` / tokens                  |
| ✅ `create()` / `restore()` factories   | ❌ Long positional constructors at call sites  |
| ✅ Restore only in the Prisma mapper    | ❌ Prisma types inside the domain              |

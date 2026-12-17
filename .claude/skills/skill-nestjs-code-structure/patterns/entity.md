---
name: entity
description: Entity patterns - domain entities for NestJS Clean Architecture
---

# Entity Pattern

Entities are pure Domain objects with a unique identity and a lifecycle. They are the absolute core of Clean Architecture.


## Practical Example

**❌ BAD: Anemic Model & Scattered Logic**
```typescript
// The UseCase manually manipulates raw properties directly (Leaky business rules)
async execute(userId: bigint) {
  const user = await this.userRepo.findById(userId); // Returns anemic object
  
  // Business logic is leaking into the UseCase instead of the Entity!
  if (user.verified) {
    throw new Error('Already verified'); 
  }
  
  // UseCase manually modifies the state directly (Dangerous raw setters)
  user.verified = true;
  user.updatedAt = new Date();
  
  await this.userRepo.save(user);
}
```

**✅ GOOD: Rich Immutable Entity (Full UseCase Example)**
```typescript
@Injectable()
export class VerifyUserUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT)
    private readonly userRepo: UserRepositoryPort
  ) {}

  async execute(command: VerifyUserCommand): Promise<void> {
    // 1. The Repository uses the PrismaMapper internally to fetch and reconstruct 
    // the DB row into a full `User` class instance (NOT a raw JSON object).
    const user = await this.userRepo.findById(command.userId);
    if (!user) throw new UserNotFoundError();
    
    // 2. The Entity protects itself. If already verified, it throws internally.
    // 3. The Entity returns a fresh immutable copy of itself with the updated state.
    // Notice how clean the UseCase is! No business rules are leaked here.
    const verifiedUser: User = user.markAsVerified(this.clock.now());
    
    // 4. Save the new immutable state back to the database.
    await this.userRepo.update(verifiedUser);
  }
}
```

## Constructor-Based Immutable Pattern (props object)

Entities are created with `new Entity(props)` — one **props object**, never positional arguments (with 10+ fields, two booleans can be swapped silently). No `create()`/`restore()` static factories: use cases build new entities, mappers rebuild persisted ones. Mutations return a **new instance**. Time is **passed in** (`now`) — the entity never reads the clock (use cases get it from `CLOCK_PORT`).

```typescript
// domain/entities/user.entity.ts
export interface UserProps {
  id: bigint; // Snowflake id, generated in the use case
  email: Email;
  password: Password; // read via getPassword(); never a public field
  firstName: string | null;
  verified: boolean;
  accountLockedUntil: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export class User {
  private readonly props: Readonly<UserProps>;

  constructor(props: UserProps) {
    this.props = Object.freeze({...props});
  }

  // 1. Read-only state via getters
  get id(): bigint { return this.props.id; }
  get verified(): boolean { return this.props.verified; }
  getPassword(): Password { return this.props.password; }

  // 2. Queries / rules take `now`
  isLocked(now: Date): boolean {
    return this.props.accountLockedUntil !== null && now < this.props.accountLockedUntil;
  }
  assertNotLocked(now: Date): void {
    if (this.isLocked(now)) throw new AccountLockedError();
  }

  // 3. Behaviour with a business rule → new instance
  markAsVerified(now: Date): User {
    if (this.props.verified) throw new UserAlreadyVerifiedError(); // DomainError, never plain Error
    return this.copy({verified: true}, now);
  }

  changePassword(newPassword: Password, now: Date): User {
    return this.copy({password: newPassword}, now);
  }

  private copy(changes: Partial<UserProps>, now: Date): User {
    return new User({...this.props, ...changes, updatedAt: now});
  }
}
```

### Persisting entity changes
- `repo.update(user)` writes only **entity-owned** fields (password, verified, names…).
- Fields that concurrent requests change (failed-attempt counters, locks, last-activity) get **dedicated atomic repository methods** (`registerFailedOtpAttempt`, `updateLastActivityAt`). Never read-modify-write them through `update(user)` — a stale copy would undo a parallel change (e.g. reset a lockout counter).


## Entity Naming

| Pattern | Example |
|---------|---------|
| `<Resource>.entity.ts` | `user.entity.ts`, `order.entity.ts` |

## Best Practices

1. **Rich Constructor** - Define all properties explicitly in the constructor, keeping most of them `public readonly`.
2. **Protect Secrets** - Keep sensitive data (like `password`) `private` and provide a specific getter method.
3. **Immutable Operations** - For major state transitions (like verification), prefer returning a completely new Entity instance to avoid side-effects.
4. **Delegate Factories** - The UseCase constructs new entities (with `nextSnowflakeId()`); the Prisma Mapper reconstructs existing ones.
6. **Domain errors** - Rule violations throw `DomainError` subclasses (e.g. `UserAlreadyVerifiedError`), never plain `Error`.
7. **Pure domain** - Entity files import only other domain files (no Nest, no Prisma).
5. **No Anemic Models** - Even without internal factories, the Entity must still contain domain rules (e.g., `isLocked()` or `markAsVerified()`).

## Do's and Don'ts

| Do | Don't |
|----|-------|
| ✅ Use `public readonly` for safe data | ❌ Use public setters (`user.verified = true`) |
| ✅ Return new instances for mutations | ❌ Keep the entity devoid of logic (Anemic Model) |
| ✅ Keep sensitive fields private | ❌ Make `password` or `tokens` public |
| ✅ Construct in Mappers / UseCases | ❌ Leak Prisma models into the domain layer |
| ✅ Throw `DomainError` subclasses | ❌ `throw new Error(...)` for business rules |

See also: `code_structure/value-object`, `code_structure/usecase`, `code_structure/repository`

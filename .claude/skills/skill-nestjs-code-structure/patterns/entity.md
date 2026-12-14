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
    const verifiedUser: User = user.markAsVerified();
    
    // 4. Save the new immutable state back to the database.
    await this.userRepo.update(verifiedUser);
  }
}
```

## Constructor-Based Immutable Pattern

In this architecture, Entities rely on strong boundaries (Mappers and Ports) for creation, meaning the Entity itself does not require internal `create()` or `restore()` factories. Instead, it uses a rich constructor and relies on an **Immutable** approach for mutations.

```typescript
// domain/entities/user.entity.ts
import { Email } from '../value-objects/email.vo';
import { Password } from '../value-objects/password.vo';

export class User {
  constructor(
    public readonly id: bigint,           // Snowflake id, generated in the use case
    public readonly email: Email,
    private readonly password: Password, // Private to encapsulate sensitive data
    public readonly firstName: string | null,
    public readonly lastName: string | null,
    public readonly verified: boolean,
    public readonly createdAt: Date,
    public readonly updatedAt: Date
  ) {}

  // 1. Getters for encapsulated properties
  getPassword(): Password {
    return this.password;
  }

  isVerified(): boolean {
    return this.verified;
  }

  // 2. Immutable Behavior (Returns a new Entity instance)
  withPassword(newPassword: Password): User {
    return new User(
      this.id,
      this.email,
      newPassword,
      this.firstName,
      this.lastName,
      this.verified,
      this.createdAt,
      new Date()
    );
  }

  // 3. Immutable Behavior with a business rule
  markAsVerified(): User {
    // Business Rule Check: Protect internal state! (DomainError, never plain Error)
    if (this.verified) {
      throw new UserAlreadyVerifiedError();
    }

    return new User(
      this.id,
      this.email,
      this.password,
      this.firstName,
      this.lastName,
      true, // State change
      this.createdAt,
      new Date() // Timestamp update
    );
  }
}
```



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

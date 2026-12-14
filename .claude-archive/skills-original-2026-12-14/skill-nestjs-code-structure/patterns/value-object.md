---
name: value-object
description: Value Object patterns - immutable domain value objects for NestJS Clean Architecture
---

# Value Object Pattern

Value Objects are immutable objects that describe characteristics without unique identity.

## Purpose

- **Encapsulation**: Bundles data with the rules that validate it, ensuring that invalid state can never exist anywhere in the application.
- **Immutability**: Value Objects cannot be changed once created. Any operation that modifies the value must return a completely new instance.
- **Type Safety**: Replaces generic primitives (like `string` or `number`) with rich domain types (like `Email` or `Money`), making the codebase self-documenting and preventing primitive obsession bugs.
- **Equality by Value**: Two Value Objects are considered equal if all their underlying properties match, not by memory reference.

### Practical Example: Why Value Objects Matter

Imagine a banking application that transfers money between accounts.

**❌ BAD: Primitive Obsession (Leaky Validation & Easy to cause bugs)**
```typescript
// 🔴 Bad: Using generic primitives (string, number) for everything.
// What happens if a developer accidentally calls `transfer(targetId, sourceId, ...)`?
// The compiler won't complain because both are just strings! We could drain the wrong account.
async transfer(sourceId: string, targetId: string, amount: number, currency: string) {
  
  // 🔴 Bad: Validation logic is scattered inside the UseCase. 
  // Every time we deal with money anywhere in the app, we have to copy-paste these checks!
  if (amount <= 0) throw new Error('Amount must be positive');
  if (currency.length !== 3) throw new Error('Invalid currency code');

  const sourceAccount = await this.repo.findById(sourceId);

  // 🔴 Bad: We must manually ensure currencies match before doing math.
  if (sourceAccount.currency !== currency) throw new Error('Currency mismatch');
  
  // 🔴 Bad: Raw numbers don't protect us. We could accidentally add instead of subtract.
  sourceAccount.balance -= amount;
}
```

**✅ GOOD: Value Objects (Type-Safe, Self-Validating, Rich Behavior)**
```typescript
// --- Step 1: UseCase (clean, no manual validation needed) ---
async transfer(sourceId: AccountId, targetId: AccountId, transferAmount: Money) {
  const sourceAccount = await this.repo.findById(sourceId);
  
  // 🟢 Good: Just one clean line. All validation happens INSIDE the Value Object automatically.
  const newBalance: Money = sourceAccount.balance.subtract(transferAmount);
  // If currencies don't match → Money throws error automatically!
  // If result is negative → Money throws error automatically!
  // No manual checks needed here at all.
}

// --- Step 2: Inside the Money Value Object (this is where the magic happens) ---
export class Money {
  constructor(
    private readonly amount: number,
    private readonly currency: string
  ) {
    // 🟢 Self-validates on creation. Invalid Money can NEVER exist.
    if (amount < 0) throw new Error('Amount cannot be negative');
    if (currency.length !== 3) throw new Error('Invalid currency code');
  }

  subtract(other: Money): Money {
    // 🟢 Currency check is built-in. No need to remember it in the UseCase.
    if (this.currency !== other.currency) {
      throw new Error('Currency mismatch');
    }
    // 🟢 Returns a NEW Money instance → constructor validates the result automatically.
    // If balance is 50 BDT and we subtract 100 BDT → new Money(-50, 'BDT') → throws error!
    return new Money(this.amount - other.amount, this.currency);
  }
}
```

## Flow

```
Request DTO → Service → Entity/Value Object → Repository → Database
Database → Repository → Entity/Value Object → Response DTO
```

## Value Object Example

```typescript
// domain/value-objects/email.vo.ts
export class Email {
  private constructor(private readonly value: string) {
    this.validate(value);
  }

  static create(email: string): Email {
    return new Email(email.toLowerCase().trim());
  }

  getValue(): string {
    return this.value;
  }

  private validate(email: string): void {
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      throw new Error('Invalid email format');
    }
  }

  equals(other: Email): boolean {
    return this.value === other.value;
  }
}
```

## Value Object Examples

```typescript
// ❌ BAD: Impure Value Object (Async & Coupled to Ports)
export class BadPassword {
  private constructor(private readonly hash: string) {}

  // 🔴 Bad: Value Objects should be pure and synchronous. They should not depend on external ports.
  static async create(plainPassword: string, hashPort: HashPort): Promise<BadPassword> {
    if (plainPassword.length < 8) throw new Error('Password too short');
    const hash = await hashPort.hash(plainPassword);
    return new BadPassword(hash);
  }

  // 🔴 Bad: Verification (hashing) is a domain service responsibility, not a value object's.
  async verify(plainPassword: string, hashPort: HashPort): Promise<boolean> {
    return hashPort.compare(plainPassword, this.hash);
  }
}

// ✅ GOOD: Pure Value Object (Sync & Decoupled)
export class Password {
  // 🟢 Good: Pure, synchronous, and only cares about the immutable value it holds.
  // The UseCase handles hashing and passes the raw hash to the Value Object.
  constructor(private readonly hash: string) {
    if (!hash || hash.trim().length === 0) {
      throw new Error('Password hash cannot be empty');
    }
  }

  getHash(): string {
    return this.hash;
  }

  equals(other: Password): boolean {
    return this.hash === other.hash;
  }
}

// Money Value Object
export class Money {
  private constructor(
    private readonly amount: number,
    private readonly currency: string
  ) {
    if (amount < 0) {
      throw new Error('Amount cannot be negative');
    }
  }

  static create(amount: number, currency: string = 'USD'): Money {
    return new Money(Math.round(amount * 100) / 100, currency);
  }

  getAmount(): number {
    return this.amount;
  }

  getCurrency(): string {
    return this.currency;
  }

  add(other: Money): Money {
    if (this.currency !== other.currency) {
      throw new Error('Currency mismatch');
    }
    return new Money(this.amount + other.amount, this.currency);
  }

  equals(other: Money): boolean {
    return this.amount === other.amount && this.currency === other.currency;
  }
}
```

## Value Object Characteristics

| Characteristic      | Description                                  |
| ------------------- | -------------------------------------------- |
| **Immutable**       | Once created, cannot be changed              |
| **No Identity**     | Two Value Objects with same values are equal |
| **Self-Validating** | Validation in constructor                    |
| **Executable**      | Methods that operate on values               |

## Value Object Naming

| Pattern                     | Example                                        |
| --------------------------- | ---------------------------------------------- |
| `<Concept>.vo.ts`           | `email.vo.ts`, `password.vo.ts`, `money.vo.ts` |
| `<Concept>.value-object.ts` | `address.value-object.ts`                      |

## Best Practices

1. **Immutable** - Never modify after creation
2. **Self-Validating** - Validate in constructor
3. **No Identity** - Use `equals()` for comparison
4. **Pure & Sync** - Keep value objects pure and synchronous (no external ports)

## Do's and Don'ts

| Do                         | Don't                     |
| -------------------------- | ------------------------- |
| ✅ Make immutable          | ❌ Allow modifications    |
| ✅ Validate in constructor | ❌ Skip validation        |
| ✅ Keep pure and sync      | ❌ Inject external ports  |
| ✅ Implement equals()      | ❌ Use reference equality |

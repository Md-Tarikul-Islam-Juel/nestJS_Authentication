---
name: value-object
description: Value Object patterns - immutable self-validating domain values for NestJS Clean Architecture
---

# Value Object Pattern

Value objects are immutable values without identity (`Email`, `Password`). Two value objects are equal when their values are equal.

## Location
`src/modules/{module}/domain/value-objects/{concept}.vo.ts`

## Purpose

- **Encapsulation**: the value and the rule that validates it live together, so an invalid value can never exist.
- **Immutability**: no setters; an operation that changes the value returns a new instance.
- **Type safety**: `Email` instead of `string` prevents mixing up arguments and documents intent.
- **Equality by value**: `equals()` compares values, not references.

### Practical Example

**❌ BAD: Primitive Obsession**
```typescript
async signIn(email: string, passwordHash: string) {
  if (!/^[^\s@]+@[^\s@]+$/.test(email)) throw new Error('bad email'); // 🔴 rule copied everywhere
}
```

**✅ GOOD: Value Object**
```typescript
const email = Email.create(rawEmail);     // 🟢 validated once, typed from here on
```

## Value Object Example

```typescript
// domain/value-objects/email.vo.ts
export class Email {
  private constructor(private readonly value: string) {
    this.validate(value);
  }

  static create(email: string): Email {
    return new Email(email);
  }

  getValue(): string {
    return this.value;
  }

  equals(other: Email): boolean {
    return this.value === other.value;
  }

  private validate(email: string): void {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      throw new Error('Invalid email format');
    }
  }
}

// domain/value-objects/password.vo.ts — holds a bcrypt HASH, never a plain password
export class Password {
  private constructor(private readonly hashedValue: string) {}

  static create(hashedPassword: string): Password {
    const value = hashedPassword.trim();
    if (!BCRYPT_HASH_REGEX.test(value)) {
      throw new Error('Password must be a bcrypt hash');
    }
    return new Password(value);
  }

  getHashedValue(): string {
    return this.hashedValue;
  }

  equals(other: Password): boolean {
    return this.hashedValue === other.hashedValue;
  }
}
```

**❌ BAD: Impure value object**
```typescript
static async create(plain: string, hasher: PasswordHasherPort) {   // 🔴 async + port inside the domain
  return new Password(await hasher.hash(plain, 12));
}
```
Hashing and comparing are use-case work through `PasswordHasherPort`; the value object only holds the result.

## Validation errors
`Email` and `Password` throw a plain `Error` because user input is already validated by the request DTO, and database values are trusted: reaching that `throw` means a bug (→ 500). A value object built from **unvalidated user input** must throw a `DomainError` subclass instead (→ 4xx), see [error.md](error.md).

## Value Object Characteristics

| Characteristic      | Description                                   |
| ------------------- | --------------------------------------------- |
| **Immutable**       | `private readonly` value, no setters          |
| **No identity**     | Compared with `equals()`                      |
| **Self-validating** | `static create()` (or the constructor) validates |
| **Pure & sync**     | No I/O, no ports, no `async`                  |

## Value Object Naming

| Pattern            | Example                          |
| ------------------ | -------------------------------- |
| `<concept>.vo.ts`  | `email.vo.ts`, `password.vo.ts`  |

## Do's and Don'ts

| Do                                   | Don't                        |
| ------------------------------------ | ---------------------------- |
| ✅ Private constructor + `create()`  | ❌ Public mutable fields     |
| ✅ Validate on creation              | ❌ Skip validation           |
| ✅ Keep pure and sync                | ❌ Inject ports / do I/O     |
| ✅ Implement `equals()`, `getValue()` | ❌ Compare by reference      |

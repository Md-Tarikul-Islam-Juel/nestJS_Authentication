---
name: database_standards
description: Prisma ORM, Unit of Work, transactions, repository pattern for PostgreSQL
---

# Comprehensive Database & Prisma Standards

This document defines the strict, non-negotiable rules for database interactions, focusing on Clean Architecture, Prisma ORM, and PostgreSQL. It is designed as a strict rulebook for both developers and AI assistants.

## 1. Schema & Data Types (PostgreSQL)

### Primary Keys (Snowflake)
- **Rule**: Always use Snowflake IDs generated in the Application (Use-Case) layer.
- **Why**: Distributed, naturally sortable by time, and prevents database-locking generation.
- ✅ `id BigInt @id` (No default value)
- ❌ `id Int @id @default(autoincrement())` or `id String @id @default(uuid())`

### Monetary Values
- **Rule**: Never use floating-point types for financial data due to rounding precision loss.
- **Why**: Financial calculations require exact, absolute precision.
- ✅ `amount Decimal @db.Decimal(10,2)` or `amount Int` (stored in minor units/cents)
- ❌ `amount Float`

### Enums
- **Rule**: Use native PostgreSQL enums for bounded, immutable states.
- **Why**: Enforces strict data integrity directly at the database level.
- ✅ `status OrderStatus @default(PENDING)` (Mapped 1:1 with a TS enum)
- ❌ `status String` (Prone to typos and invalid states)

### Audit Fields
- **Rule**: Every single model must automatically track creation and update times.
- ✅ `createdAt DateTime @default(now())`
- ✅ `updatedAt DateTime @updatedAt`

### Soft Deletes
- **Rule**: Use a nullable `deletedAt` field instead of hard deleting rows (`DELETE FROM`).
- **Why**: Preserves historical data and maintains referential integrity.
- ✅ `deletedAt DateTime?`
- **Unique Constraints Rule**: Unique constraints must explicitly ignore soft-deleted rows (e.g., via Prisma's index-level `where` clauses or PostgreSQL partial indexes) so a user can re-register an `email` or `slug` if the old one was soft-deleted.

## 2. Naming & Database Conventions

### Model Names
- **Rule**: Prisma models must be `PascalCase` and strictly **singular**.
- **Why**: Models represent a single entity class in the TypeScript application layer.
- ✅ `model User { ... }` or `model OrderLineItem { ... }`
- ❌ `model Users { ... }` or `model order_line_item { ... }`

### Table Names
- **Rule**: Underlying PostgreSQL tables must be `snake_case` and **plural**, mapped explicitly via `@@map`.
- **Why**: Aligns with traditional SQL naming conventions while keeping the Prisma Client code clean.
- ✅ `@@map("users")` or `@@map("order_line_items")`
- ❌ Omitting `@@map` (which defaults the table name to the PascalCase model name)

### Column Names
- **Rule**: Prisma fields must be `camelCase`, explicitly mapped to `snake_case` in PostgreSQL using `@map`.
- **Why**: Keeps TypeScript code idiomatic (camelCase) while keeping the database schema idiomatic (snake_case).
- ✅ `firstName String @map("first_name")`
- ❌ `first_name String` or `firstName String` (without `@map`)

### Index & Constraint Names
- **Rule**: Always explicitly name your indexes and unique constraints using a standard prefix (`idx_`, `unq_`).
- **Why**: Prevents Prisma from auto-generating unreadable names, making raw SQL debugging and database migrations much easier to read.
- ✅ `@@index([userId], name: "idx_orders_user_id")`
- ✅ `@@unique([email], name: "unq_users_email")`
- ❌ `@@index([userId])` (Relies on Prisma's auto-generated name)

## 3. Relational Guidelines

### Foreign Keys
- **Rule**: Must be `BigInt` to match the target Primary Key and explicitly mapped to `snake_case`.
- **Why**: Ensures index compatibility and DB-level naming consistency.
- ✅ `userId BigInt @map("user_id")`
- ❌ `userId Int` or `userId BigInt` (without `@map`)

### Referential Actions: Restrict (Default)
- **Rule**: Use `onDelete: Restrict` for critical or loosely coupled relationships.
- **Why**: Acts as a safety net. You should never be able to accidentally delete a `User` if they have attached `Orders` or `Invoices`.
- ✅ `@relation(fields: [userId], references: [id], onDelete: Restrict)`

### Referential Actions: Cascade
- **Rule**: Only use `onDelete: Cascade` for strict parent-child (composition) relationships where the child has no meaning without the parent.
- **Why**: Prevents orphaned data while isolating destructive cascades.
- ✅ `@relation(fields: [orderId], references: [id], onDelete: Cascade)` (e.g., An `OrderLineItem` is automatically deleted when its parent `Order` is deleted)

### N:M (Many-to-Many) Relations
- **Rule**: Always use **explicit join tables** with their own primary key (`id BigInt @id`) rather than Prisma's implicit many-to-many arrays.
- **Why**: Business requirements always evolve. An explicit table allows you to easily add metadata (e.g., `assignedAt`, `assignedBy`) to the relationship later without a painful database migration.
- ✅ **Explicit Model:**
  ```prisma
  model UserRole {
    id     BigInt @id
    userId BigInt @map("user_id")
    roleId BigInt @map("role_id")
    
    user   User   @relation(fields: [userId], references: [id], onDelete: Restrict)
    role   Role   @relation(fields: [roleId], references: [id], onDelete: Restrict)
    
    @@map("user_roles")
  }
  ```
- ❌ **Implicit Relation:** `roles Role[]` (Prisma handles the join table magically, blocking any future metadata additions)

## 5. Transactions & Unit of Work (UoW) - Comprehensive Guideline

The **Unit of Work (UoW)** pattern is the absolute backbone of data consistency. It ensures that a business use-case either completely succeeds or entirely rolls back.

### 5.1. The Golden Rules of UoW

#### 1. Use-Case is the Boundary
- **Rule**: Transactions must ONLY be initiated in the Application layer (Use-Cases).
- **Why**: The Use-Case orchestrates business logic across multiple domains. Repositories only handle data access and should never be aware of transaction boundaries.
- ✅ `this.uow.withTransaction(...)` called inside `TransferFundsUseCase`.
- ❌ `this.prisma.$transaction(...)` called inside `AccountRepository`.

#### 2. Inject UoW, Not Prisma
- **Rule**: Use-Cases must inject a `UnitOfWorkPort` interface, never `PrismaClient` directly.
- **Why**: Enforces Clean Architecture (Dependency Inversion). The Use-Case should not know the underlying ORM is Prisma.
- ✅ `constructor(private readonly uow: UnitOfWorkPort)`
- ❌ `constructor(private readonly prisma: PrismaClient)`

#### 3. No External Calls inside UoW
- **Rule**: Never place slow, unpredictable operations (like Stripe API calls or sending emails) *inside* the UoW closure.
- **Why**: If an external API hangs for 5 seconds, your database transaction locks stay open for 5 seconds, bringing your database to a halt.
- ✅ Execute `await stripe.charge()` **before** or **after** the `withTransaction()` block.
- ❌ Putting `await stripe.charge()` **inside** the `withTransaction()` block.

#### 4. No Nested Transactions
- **Rule**: Prisma does not support nested interactive transactions.
- **Why**: A UoW must be a single, flat closure. Calling a Use-Case from within another Use-Case's active UoW is an anti-pattern.

### 5.2. Tx-Scoped Repositories (The Injection Mechanism)
- **Rule**: To share a transaction across multiple repositories, every repository must implement a `withTx` binding method.
- **Why**: This prevents polluting the Domain layer with Prisma-specific transaction objects. It creates a temporary clone of the repository permanently bound to the active transaction context.
- ✅ **Implementation:**
  ```typescript
  withTx(tx: Prisma.TransactionClient): IAccountRepository {
    return new AccountRepository(tx); // Returns a new instance bound to the tx
  }
  ```

### 5.3. The UoW Port Interface
- **Location**: `src/common/persistence/uow/uow.port.ts`
- **Rule**: This is a shared port used across all modules. Module-specific implementations (the adapters) should reside in `src/modules/{module}/infrastructure/uow/`.
- ✅ **Definition:**
  ```typescript
  import { Prisma } from '../../../platform/prisma/client';

  export interface UnitOfWorkPort {
    withTransaction<T>(
      fn: (tx: Prisma.TransactionClient) => Promise<T>,
      options?: {
        isolationLevel?: Prisma.TransactionIsolationLevel;
        maxWait?: number;
        timeout?: number;
      }
    ): Promise<T>;
  }
  ```

### 5.4. Full UoW Implementation Pattern
```typescript
@Injectable()
export class TransferFundsUseCase {
  constructor(
    @Inject('UnitOfWorkPort') private readonly uow: UnitOfWorkPort,
    @Inject('IAccountRepository') private readonly accountRepo: IAccountRepository,
  ) {}

  async execute(fromAccountId: bigint, toAccountId: bigint, amount: Decimal): Promise<void> {
    // 1. External validations happen BEFORE the transaction (No DB Locking)
    await this.kycService.verifyAccountsActive(fromAccountId, toAccountId);

    // 2. Start the Unit of Work (We elevate isolation to prevent race conditions)
    return this.uow.withTransaction(async (tx) => {
      // 3. Bind Repository to the transaction
      const txAccountRepo = this.accountRepo.withTx(tx);
      
      // 4. Load entities (Ideally with FOR UPDATE locks inside the repo to prevent race conditions)
      const sender = await txAccountRepo.findByIdWithLock(fromAccountId);
      const receiver = await txAccountRepo.findByIdWithLock(toAccountId);
      
      // 5. Execute Atomic Business Logic
      if (!sender.canWithdraw(amount)) {
        throw new DomainException('INSUFFICIENT_FUNDS'); // Triggers AUTOMATIC ROLLBACK!
      }
      
      sender.withdraw(amount);
      receiver.deposit(amount);
      
      // 6. Save both states safely
      await txAccountRepo.update(sender);
      await txAccountRepo.update(receiver);
      
      // Triggers AUTOMATIC COMMIT!
    }, { isolationLevel: 'RepeatableRead' }); 
  }
}
```

### 5.5. Rollbacks & Error Handling
- **Rule**: Always `throw` an exception (e.g., `DomainException`) to abort and roll back a transaction.
- **Why**: Prisma automatically triggers a `ROLLBACK` on rejected promises. If you `catch` an error inside the UoW and don't re-throw it, Prisma assumes success and commits the failed state.
- ✅ `if (!valid) throw new DomainException('ERROR');` (Triggers ROLLBACK)
- ❌ `try { ... } catch (e) { console.log(e); }` (Triggers COMMIT despite error!)

### 5.6. Isolation Levels
- **Rule**: Override the default PostgreSQL isolation level (`ReadCommitted`) to `RepeatableRead` or `Serializable` for strict financial operations.
- **Why**: Prevents race conditions (e.g., double-booking, concurrent wallet deductions) when multiple requests hit the exact same row simultaneously.
- ✅ `this.uow.withTransaction(fn, { isolationLevel: 'RepeatableRead' })`
- ❌ Relying on the default isolation level for banking/wallet transfers.

## 6. Security & Compliance

### PII Data Handling
- **Rule**: Personally Identifiable Information (PII) must be masked or redacted at the Mapper layer before leaving the Infrastructure tier.
- **Why**: Prevents sensitive data (like physical addresses or raw contact details) from accidentally leaking into application logs, external APMs, or unauthorized API payloads.
- ✅ Explicitly mapping only safe fields: `return new UserEntity({ id: dbUser.id, role: dbUser.role })`
- ❌ Returning the raw Prisma model directly to the Controller: `return dbUser;`

### Database Pagination
- **Reference**: For comprehensive rules and DTO implementation, refer to the dedicated pagination skill: `skill-nestjs-pagination` -> [PAGINATION_IMPLEMENTATION.md](../../skill-nestjs-pagination/patterns/PAGINATION_IMPLEMENTATION.md).


## 7. Good vs Bad Practices

| Area | ✅ Good Practice (Industry Standard) | ❌ Bad Practice (Anti-Pattern) |
|---|---|---|
| **IDs** | Generate Snowflake BigInts in Use-Case | `@default(autoincrement())` or DB-generated UUIDs |
| **Money** | `amount Decimal @db.Decimal(10,2)` | `amount Float` (Causes rounding precision loss) |
| **Logic** | Business logic isolated in Domain Entities | Business logic scattered in Prisma `findMany` callbacks |
| **Leakage** | Mapping Prisma types to Domain Entities | Returning `UserCreateInput` to Controllers |
| **Deletes** | Soft deletes with `deletedAt` | Hard `DELETE FROM` statements |
| **N:M** | Explicit join model (e.g., `UserRoles`) | Prisma implicit relation (`users User[]`) |
| **Connections** | External connection pooling (PgBouncer) | Unlimited direct connections |

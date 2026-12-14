---
name: nestjs-database-standards
description: Prisma 7 + PostgreSQL rules - schema types, naming/@map, relations and referential actions, soft delete, indexes, migrations, Unit of Work transactions, tx-scoped repositories, isolation, locking, PII, pooling. Use for schema changes, migrations, repositories or any DB logic.
---

# Database & Prisma Standards

## Schema
| Concern | ✅ | ❌ |
|---|---|---|
| PK | `id BigInt @id` (Snowflake, set in use case) | `@default(autoincrement())`, `uuid()` |
| FK | `userId BigInt @map("user_id")` | `Int`, missing `@map` |
| Money | `Decimal @db.Decimal(12,2)` or `Int` minor units | `Float` |
| States | native enum `status OrderStatus @default(PENDING)` | free `String` |
| Strings | bounded `@db.VarChar(n)` where a max exists | unbounded for codes/slugs |
| Audit | `createdAt DateTime @default(now()) @map("created_at")`, `updatedAt DateTime @updatedAt @map("updated_at")` on every model | missing |
| Delete | new models: `deletedAt DateTime? @map("deleted_at")` (soft delete) | `DELETE FROM` for business data |

- Models PascalCase singular; tables `@@map("snake_plural")`; fields camelCase + `@map("snake_case")`.
- Name every index/unique: `@@index([userId], map: "idx_orders_user_id")`, `@@unique([email], map: "unq_users_email")`.
- Uniques must ignore soft-deleted rows → PostgreSQL partial unique index (`WHERE deleted_at IS NULL`) in a SQL migration.
- Index every FK and every column used in `where`/`orderBy` of hot queries; composite index order = equality columns first, then range/sort.

## Relations
- Default `onDelete: Restrict`; `Cascade` only for true composition (line items of an order).
- N:M = explicit join model with its own `id BigInt @id` + metadata (`assignedAt`, `assignedBy`), never implicit `Role[]`.
- Multi-tenant tables carry `organizationId` (indexed) and every query filters by it.

## Prisma 7 setup
- Connection URL in `prisma.config.ts` (not `schema.prisma`); client built with a driver adapter (`new PrismaClient({adapter: new PrismaPg({connectionString})})`) in `platform/prisma/prisma.service.ts`.
- Only repository adapters import Prisma types.
- Soft delete: `platform/prisma/extensions/soft-delete.extension.ts` auto-adds `deletedAt: null` to reads. Legacy RBAC/org/courier models use `isDeleted Boolean` instead — they're listed in `MODELS_WITHOUT_DELETED_AT` and must filter `isDeleted: false` explicitly. A new model without `deletedAt` must be added to that set.
- `select` only needed columns; avoid N+1 (`include`/batched `in` queries); paginate every list (see `nestjs-pagination`).
- Pool via PgBouncer/`connection_limit` in production; never unlimited direct connections.

## Migrations
- `npx prisma migrate dev --name <verb_noun>` locally; `prisma migrate deploy` in CI/prod. Never edit an applied migration; add a new one.
- Destructive changes in steps: add nullable → backfill → enforce NOT NULL → drop old — every step reversible and compatible with the running app version.
- Raw SQL (partial indexes, triggers) goes in the generated migration's `migration.sql`.

## Transactions (Unit of Work)
- Boundary = use case. Inject `@Inject(UNIT_OF_WORK_PORT) uow: UnitOfWorkPort`; never `PrismaClient`/`$transaction` in use cases or repositories.
- Share the tx via tx-scoped repos: `const repo = this.userRepo.withTx(tx)`. Port signature `withTx(tx: TransactionHandle)` (opaque `unknown`); the adapter casts to `Prisma.TransactionClient`. Implement queries once in a base class taking the client; root + tx-scoped classes extend it.
```ts
await this.uow.withTransaction(async tx => {
  const accounts = this.accountRepo.withTx(tx);
  const from = await accounts.findByIdForUpdate(cmd.fromId);   // SELECT … FOR UPDATE
  if (!from.canWithdraw(cmd.amount)) throw new InsufficientFundsError(); // throw ⇒ ROLLBACK
  from.withdraw(cmd.amount);
  await accounts.update(from);
}, {isolationLevel: 'RepeatableRead', timeout: 10_000});
```
- No external I/O (HTTP, email, queues, payments) inside the closure — do it before, or after commit (outbox for guaranteed delivery).
- No nested transactions; never call another use case's UoW from inside one.
- Never swallow errors inside the closure (a caught error commits). Re-throw domain errors.
- `RepeatableRead`/`Serializable` + row locks for money/inventory/counters; retry serialization failures (P2034) with bounded backoff.
- Prefer atomic single statements for counters (`update … data: {stock: {decrement: n}}` with a `where` guard) over read-modify-write.

## Errors & security
- Map Prisma errors in adapters/filter: P2002 → 409 conflict, P2025 → 404, P2003 → 409/422 FK violation.
- Map rows → domain entities in `<x>.prisma.mapper.ts`; never return Prisma models past infrastructure; strip/mask PII (`common/data-protection`) before logging.
- Parameterized queries only (`$queryRaw` tagged template, never `$queryRawUnsafe` with input).

---
name: nestjs-database-standards
description: Prisma 7 + PostgreSQL rules - schema, indexes, relations, soft delete, client setup, query performance, zero-downtime migrations, transactions, locking, testing. Use for schema, migration, repository or DB work.
---

# Database (Prisma 7 + PostgreSQL)

> Examples use placeholder names (`Account`, `order`, `cmd`) — adapt to the real module. Deep details: [reference.md](reference.md) — read it for client setup, indexing, performance, migrations, security or testing work.

## Schema
| Concern | Use | Not |
|---|---|---|
| PK / FK | `id BigInt @id` (Snowflake from use case) · `userId BigInt @map("user_id")` | autoincrement, uuid, `Int` FK |
| money | `Decimal @db.Decimal(12,2)` or `Int` minor units | `Float` |
| state | native enum | free `String` |
| time | `DateTime @db.Timestamptz(3)` | `timestamp` w/o zone |
| strings | `@db.VarChar(n)` when bounded | unbounded codes/slugs |
| JSON | `Json @db.JsonB` only for schemaless data | queryable data in JSON |
| audit | `createdAt @default(now())`, `updatedAt @updatedAt` on every model | — |
| delete | new models `deletedAt DateTime?` | hard `DELETE` of business data |
| concurrency | `version Int @default(0)` on contested aggregates | last-write-wins |
- Models PascalCase singular `@@map("snake_plural")`; fields `@map("snake_case")`; named indexes `map: "idx_…"`, uniques `map: "unq_…"`.
- Relations: default `onDelete: Restrict`; `Cascade` only for composition; N:M = explicit join model with own id + metadata.
- Tenant tables carry indexed `organizationId`; every query filters it.
- DB enforces invariants too: NOT NULL, FK, unique, `CHECK` (SQL migration).

## Must-know (details in reference.md)
- Index FKs + hot `where`/`orderBy`; composite = tenant → equality → range; soft-delete-aware uniques are partial indexes.
- Prisma 7: `prisma-client` generator with `output`, driver adapter with explicit pool timeouts, `$extends` (no `$use`), Prisma types only in adapters/mappers.
- Soft delete via `soft-delete.extension.ts`; legacy `isDeleted` models (in `MODELS_WITHOUT_DELETED_AT`) filter `isDeleted: false` manually.
- `select` needed columns · no N+1 · paginate every list · get-or-create = unique constraint + catch P2002.
- Migrations: `migrate dev` locally / `migrate deploy` in CD; never edit applied migrations or `db push` shared DBs; expand → backfill → contract; big tables `CONCURRENTLY` / `NOT VALID`.
- Raw SQL only as tagged templates (`$queryRawUnsafe` banned).

## Transactions
```ts
await this.uow.withTransaction(async tx => {
  const accounts = this.accountRepo.withTx(tx);
  const from = await accounts.findByIdForUpdate(cmd.fromId);            // SELECT … FOR UPDATE
  if (!from.canWithdraw(cmd.amount)) throw new InsufficientFundsError(); // throw ⇒ rollback
  await accounts.update(from.withdraw(cmd.amount));
}, {isolationLevel: 'RepeatableRead', timeout: 10_000, maxWait: 2_000});
```
- Boundary = use case via `UNIT_OF_WORK_PORT`; repos expose `withTx(tx: TransactionHandle)`; no `$transaction` in use cases/repos.
- No external I/O inside (do it before, or after commit / outbox). No nesting. Never swallow errors inside.
- Money/stock/counters: `RepeatableRead`/`Serializable` + row locks, consistent lock order, retry P2034 with backoff; prefer atomic `{decrement: n}` with a `where` guard.
- Optimistic: `updateMany({where: {id, version}, data: {…, version: {increment: 1}}})`, `count === 0` → 409.

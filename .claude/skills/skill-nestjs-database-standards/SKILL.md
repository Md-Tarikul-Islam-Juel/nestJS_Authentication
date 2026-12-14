---
name: nestjs-database-standards
description: Prisma 7 + PostgreSQL best practices - schema types, naming/@map, relations, soft delete, indexing strategy, Prisma 7 setup (prisma-client generator, driver adapter, pool, extensions), query performance, zero-downtime migrations, Unit of Work transactions, isolation/locking/optimistic concurrency, error mapping, testing, PII. Use for schema changes, migrations, repositories or any DB logic.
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
| Time | `DateTime @db.Timestamptz(3)` (UTC, ms) | `timestamp` without zone |
| JSON | `Json @db.JsonB` only for truly schemaless data; typed via a Zod/TS schema in the adapter | JSON for queryable/relational data |
| Email/case-insensitive | store lowercased + unique on it (or `citext`) | case-sensitive duplicates |
| Concurrency | `version Int @default(0)` on aggregates edited concurrently | last-write-wins on contested rows |

- Models PascalCase singular; tables `@@map("snake_plural")`; fields camelCase + `@map("snake_case")`.
- Name every index/unique: `@@index([userId], map: "idx_orders_user_id")`, `@@unique([email], map: "unq_users_email")`.
- Uniques must ignore soft-deleted rows → PostgreSQL partial unique index (`WHERE deleted_at IS NULL`) in a SQL migration.
- Index every FK and every column used in `where`/`orderBy` of hot queries; composite index order = equality columns first, then range/sort; tenant column (`organizationId`) first in tenant-scoped composites.
- Partial indexes for hot subsets (`WHERE deleted_at IS NULL`, `WHERE status = 'PENDING'`); expression indexes for `lower(email)`; GIN for JSONB/full-text/trigram search. Don't index low-cardinality columns alone.
- Business invariants the DB can enforce go in the DB too: NOT NULL, uniques, FKs, `CHECK` constraints (amount ≥ 0) via SQL migration.

## Relations
- Default `onDelete: Restrict`; `Cascade` only for true composition (line items of an order).
- N:M = explicit join model with its own `id BigInt @id` + metadata (`assignedAt`, `assignedBy`), never implicit `Role[]`.
- Multi-tenant tables carry `organizationId` (indexed) and every query filters by it.

## Prisma 7 setup
- Generator: `provider = "prisma-client"` with required `output` (saas-backend: `src/platform/prisma/generated`); import from that path, not `@prisma/client`. `prisma-client-js` is deprecated — migrate when touching a project still on it.
- `prisma.config.ts` holds schema path, migrations path and datasource URL for the CLI; env vars are **not** auto-loaded (`import 'dotenv/config'`). Seeding is explicit (`prisma db seed`), not run by `migrate`.
- Client requires a driver adapter: `new PrismaClient({adapter: new PrismaPg({connectionString, max, connectionTimeoutMillis: 5_000, idleTimeoutMillis: 30_000})})` in `platform/prisma/prisma.service.ts` — set timeouts explicitly (pg default connect timeout is 0 = wait forever). Pool size per instance × replicas must stay below Postgres `max_connections`; use PgBouncer (transaction mode) at scale.
- `$use` middleware is gone → Client Extensions (`$extends`) for soft delete, auditing, tenancy filters (`platform/prisma/extensions/`). Prisma metrics were removed → use OpenTelemetry tracing.
- Lifecycle: `onModuleInit` → `$connect()`, `onModuleDestroy` → `$disconnect()`; set `statement_timeout`/`lock_timeout` per role or connection to stop runaway queries.
- Only repository adapters import Prisma types; `Prisma.validator()` is replaced by `satisfies`.
- Soft delete: `platform/prisma/extensions/soft-delete.extension.ts` auto-adds `deletedAt: null` to reads. Legacy RBAC/org/courier models use `isDeleted Boolean` instead — they're listed in `MODELS_WITHOUT_DELETED_AT` and must filter `isDeleted: false` explicitly. A new model without `deletedAt` must be added to that set.

## Query performance
- `select` only needed columns (never fetch `password` unless needed); avoid N+1 with `include`/`in` batching; paginate every list (see `nestjs-pagination`).
- Bulk writes: `createMany({skipDuplicates: true})`, `updateMany`, chunks of ≤ 1,000; long backfills in batches outside request handlers (queue job).
- Upserts and get-or-create race → rely on the unique constraint + catch P2002, not check-then-insert.
- Heavy reports/aggregations: `$queryRaw`/TypedSQL with tagged templates, read replica if available; verify plans with `EXPLAIN (ANALYZE, BUFFERS)`; log slow queries (> 200 ms) with request id.
- Cache hot read-mostly data in Redis with explicit invalidation; never cache tenant data under a non-tenant key.

## Migrations (zero-downtime)
- `prisma migrate dev --name <verb_noun>` locally (use `--create-only` to hand-edit SQL first); `prisma migrate deploy` in CI/CD before the new app version starts. Never edit an applied migration; never `db push` against shared environments.
- CI drift check: `prisma migrate diff --from-migrations prisma/migrations --to-schema prisma/schema.prisma --exit-code` (fails if schema and migrations disagree).
- Expand → migrate → contract: add nullable column/new table → deploy code writing both → backfill in batches → enforce NOT NULL/constraints → switch reads → drop old in a later release. Every step must work with the previous app version.
- Large tables: `CREATE INDEX CONCURRENTLY` (in its own migration, no transaction), add constraints `NOT VALID` then `VALIDATE CONSTRAINT`, avoid column type rewrites, set `lock_timeout` in the migration.
- Raw SQL (partial indexes, CHECKs, triggers, extensions) lives in the migration's `migration.sql`. Seeds are idempotent upserts.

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
- Optimistic concurrency for user-edited aggregates: `updateMany({where: {id, version}, data: {..., version: {increment: 1}}})`; `count === 0` ⇒ `ConcurrentModificationError` (409).
- Keep transactions short (ms, not seconds); default `timeout` ≤ 10 s, `maxWait` ≤ 2 s; lock rows in a consistent order to avoid deadlocks.

## Errors & security
- Map Prisma errors in adapters/filter: P2002 → 409 conflict, P2025 → 404, P2003 → 409/422 FK violation, P2034 → retry then 409.
- Map rows → domain entities in `<x>.prisma.mapper.ts`; never return Prisma models past infrastructure; strip/mask PII (`common/data-protection`) before logging.
- Parameterized queries only (`$queryRaw` tagged template, never `$queryRawUnsafe` with input).
- Least-privilege DB roles: app role has DML only; migrations run with a separate owner role. Optional Postgres Row-Level Security on tenant tables as defense in depth.
- Encrypt sensitive columns at application level (tokens, national IDs); backups encrypted, PITR enabled, restore tested.

## Testing
Repository adapters: integration tests against a real Postgres (Docker/Testcontainers), migrations applied, each test in a rolled-back transaction or truncated schema. Use cases: fake ports, no DB. Never mock Prisma for repository tests.

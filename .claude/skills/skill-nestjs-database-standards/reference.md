# Database — Reference

Loaded on demand from `SKILL.md`. Details for setup, performance, migrations, security and testing.

## Indexes
FKs and hot `where`/`orderBy` columns · composite: tenant → equality → range/sort · partial (`WHERE deleted_at IS NULL`) incl. soft-delete-aware uniques · expression (`lower(email)`) · GIN for JSONB/full-text/trigram · never a lone low-cardinality index.

## Prisma 7 setup
- Generator `provider = "prisma-client"` + required `output` (saas: `src/platform/prisma/generated`); import from there. `prisma-client-js` is deprecated (nestJS_Authentication still uses it → migrate).
- `prisma.config.ts` = CLI config (schema, migrations, URL); load env yourself (`import 'dotenv/config'`); seed explicitly (`prisma db seed`).
- Client: `new PrismaClient({adapter: new PrismaPg({connectionString, max, connectionTimeoutMillis: 5_000, idleTimeoutMillis: 30_000})})` — pg's default connect timeout is infinite. Pool × replicas < `max_connections`; PgBouncer (transaction mode) at scale.
- `$use` removed → `$extends` (soft delete, audit, tenancy). Metrics removed → OpenTelemetry. `Prisma.validator()` → `satisfies`.
- `$connect` in `onModuleInit`, `$disconnect` in `onModuleDestroy`; `statement_timeout` + `lock_timeout` on the app role.
- Soft delete: `platform/prisma/extensions/soft-delete.extension.ts` adds `deletedAt: null`. Legacy models use `isDeleted` (listed in `MODELS_WITHOUT_DELETED_AT`) → filter `isDeleted: false` yourself; add new non-`deletedAt` models to that set.
- Prisma types only inside repository adapters/mappers.

## Queries
`select` only needed columns · no N+1 (`include` / `in` batches) · paginate every list · bulk `createMany({skipDuplicates})`, chunks ≤ 1,000, backfills in queue jobs · get-or-create = unique constraint + catch P2002 · reports via `$queryRaw`/TypedSQL tagged templates (replica if available) · check `EXPLAIN (ANALYZE, BUFFERS)` · log queries > 200 ms · Redis cache with tenant-scoped keys + invalidation.

## Migrations (zero downtime)
- `migrate dev --name verb_noun` (`--create-only` to edit SQL) locally; `migrate deploy` in CD before new code. Never edit applied migrations; never `db push` on shared DBs.
- CI drift check: `prisma migrate diff --from-migrations prisma/migrations --to-schema prisma/schema.prisma --exit-code`.
- Expand → dual-write → batched backfill → constrain → switch reads → contract next release; each step compatible with the previous app version.
- Big tables: `CREATE INDEX CONCURRENTLY` (own migration), constraints `NOT VALID` then `VALIDATE`, no type rewrites, `SET lock_timeout`.

## Security & testing
Parameterized SQL only (`$queryRawUnsafe` banned) · rows → entities via mapper, never leak models · mask PII in logs · app role DML-only, separate migration role · optional RLS on tenant tables · app-level encryption for sensitive columns · encrypted backups with tested PITR.
Repository tests hit real Postgres (Testcontainers), migrations applied, isolated per test; never mock Prisma.

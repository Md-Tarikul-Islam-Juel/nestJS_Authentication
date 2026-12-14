---
name: nestjs-id-slug-strategy
description: Snowflake BigInt IDs and URL slugs for every entity - generation location, utilities, JSON serialization, parsing, collisions, Prisma schema, anti-patterns. Use when creating entities/tables, IDs, slugs or ID route params.
---

# ID & Slug Strategy

## Snowflake IDs (all PKs/FKs)
- 64-bit `[41 timestamp][10 machine][12 seq]` → Prisma `id BigInt @id` (no default), FKs `BigInt`. Never `Int @default(autoincrement())` or UUID.
- `SNOWFLAKE_MACHINE_ID` (0–1023) must be unique per running instance (K8s/replicas).
- Utils `src/common/utils/snowflake.util.ts`:
  - `nextSnowflakeId(): bigint` · `nextSnowflakeIdString(): string` · `nextSnowflakeIds(n): bigint[]`
  - `parseSnowflakeId(str): bigint` (throws domain `INVALID_ID`) · `isValidSnowflakeId(v): boolean`
  - `extractSnowflakeTimestamp(id): Date` — debugging/analytics only, never business logic.
- **Generate in the use case**, pass to the repository port; repositories never create IDs.
```ts
const id = nextSnowflakeId();
const slug = slugWithRandomSuffix(toSlug(cmd.name) || `shop-${id}`);
return this.shopRepo.create({id, slug, ...cmd});      // @Inject(SHOP_REPOSITORY_PORT) shopRepo: ShopRepositoryPort
```
- API: IDs are **decimal strings** (`id.toString()`), never raw bigint/number. Incoming params: `ParseSnowflakePipe` (`common/pipes/parse-snowflake.pipe.ts`) → bigint; invalid → 400.
- BigInt → string globally via `common/interceptors/bigint-serializer.interceptor.ts`.
- Response DTO fields: `@ApiProperty({type: String, example: '694455946444804097'}) id!: string`.

## Slugs (any resource addressed by a public URL)
- Format `^[a-z0-9]+(?:-[a-z0-9]+)*$`, ≤200 chars, diacritics stripped, always a random 10-char suffix.
- Utils `src/common/utils/slug.util.ts`: `toSlug(name)` · `slugWithRandomSuffix(base)` (preferred) · `slugWithSuffix(base, n)` (legacy) · `randomSlugSuffix()` · `isValidSlug(s)`.
- Prisma: `slug String @unique @db.VarChar(200)` (scope with `@@unique([orgId, slug])` when tenant-scoped).
- Blank name → `"<resource>-<id>"`. Create collision (P2002 on slug) → retry with a new random suffix (max 3). Update → regenerate only when `name` changes; ignore collision with the same entity.
- Slugs are for **reads** (`GET /shops/:slug`); all mutations use the Snowflake ID.

## Anti-patterns
autoincrement/UUID PKs · ID created in repository · bigint in JSON · numeric `suffix++` loops · re-slugging on every update · slug in PATCH/DELETE paths.

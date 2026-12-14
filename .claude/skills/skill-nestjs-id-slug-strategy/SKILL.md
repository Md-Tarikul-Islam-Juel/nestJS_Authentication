---
name: nestjs-id-slug-strategy
description: Snowflake BigInt IDs and URL slugs - generation, utilities, serialization, parsing, collisions. Use when creating entities/tables, IDs, slugs or ID route params.
---

# IDs & Slugs

> **If the files/utilities named here don't exist in the current repo:** treat this skill as the spec — create them exactly as described (same paths, names, signatures) instead of inventing alternatives; never import a path you haven't verified exists.
> Code samples use placeholder names (`shops`, `cmd`) — replace with the real module's names; verify every import path exists.

## Snowflake IDs (every PK/FK)
- `id BigInt @id` (no default); FKs `BigInt`. Unique `SNOWFLAKE_MACHINE_ID` (0–1023) per instance.
- Generate in the **use case**, pass to the repository. Utils (`common/utils/snowflake.util.ts`): `nextSnowflakeId()`, `nextSnowflakeIdString()`, `nextSnowflakeIds(n)`, `parseSnowflakeId(s)` (throws `INVALID_ID`), `isValidSnowflakeId(v)`, `extractSnowflakeTimestamp(id)` (debug only).
- API: decimal **strings**; `bigint-serializer.interceptor.ts` converts globally; response DTO `@ApiProperty({type: String}) id!: string`.
- Route params: `@Param('id', ParseSnowflakePipe) id: bigint` (invalid → 400).

## Slugs (resources with public URLs)
- `^[a-z0-9]+(?:-[a-z0-9]+)*$`, ≤ 200 chars, diacritics stripped, random 10-char suffix.
- Utils (`common/utils/slug.util.ts`): `toSlug(name)`, `slugWithRandomSuffix(base)` (default), `isValidSlug(s)`; `slugWithSuffix(base, n)` legacy only.
- Prisma `slug String @unique @db.VarChar(200)` (or `@@unique([organizationId, slug])`).
- Blank name → `<resource>-<id>`. P2002 on create → retry new suffix (max 3). Regenerate only when `name` changes.
- Slugs for reads only; mutations use the ID.
```ts
const id = nextSnowflakeId();
const slug = slugWithRandomSuffix(toSlug(cmd.name) || `shop-${id}`);
await this.shops.create({id, slug, ...cmd});
```

## Never
autoincrement/UUID PK · ID created in repository · bigint/number in JSON · `suffix++` loops · slug in PATCH/DELETE paths.

# ID & Slug Strategy

> **Scope**: Applies to every entity in the system. No exceptions.

---

## 1. Snowflake IDs

All PKs and FKs use **Snowflake IDs** (64-bit BigInt). Never use `Int`, `autoincrement()`, or UUID.

```
Layout : [41-bit timestamp][10-bit machine][12-bit seq]  →  64-bit BIGINT (8 bytes)

// Example — generated 2026-04-01 08:00 UTC, machine 1, seq 1
DB  : 694455946444804097      ← BIGINT stored in PostgreSQL
API : "694455946444804097"    ← string in JSON (BigInt is not JSON-safe)
```

**Location**: `src/common/utils/snowflake.util.ts`
```typescript
// ── Generation ──────────────────────────────────────────────
nextSnowflakeId(): bigint            // use in create use-cases
nextSnowflakeIdString(): string      // when string form is needed immediately
nextSnowflakeIds(count: number): bigint[]  // bulk creation — N unique IDs in one call

// ── Parsing / Coercion ───────────────────────────────────────
parseSnowflakeId(str: string): bigint
// Safely parses a decimal string → bigint.
// Throws InvalidIdError (DomainError, 400, INVALID_ID) if the string is not a valid Snowflake.
// Used by ParseSnowflakeIdPipe (src/common/pipes/parse-snowflake-id.pipe.ts) for route params.

// ── Validation ───────────────────────────────────────────────
isValidSnowflakeId(value: unknown): boolean
// Returns true when value is a bigint or a decimal-digit string that
// falls within the valid Snowflake range (> 0, fits in 64-bit signed int).
// Use as a guard before any repo lookup to reject obviously malformed IDs.

// ── Introspection (debug / analytics) ────────────────────────
extractSnowflakeTimestamp(id: bigint): Date
// Shifts out the machine + seq bits and returns the embedded UTC timestamp.
// Useful for audit logs, analytics, and debugging — never for business logic.
```


### ID Generation (Use Case)

The ID is **always** generated in the use-case layer and passed into the repository. Never generate it inside the repository.

```typescript
// application/use-cases/create-xxx.usecase.ts
import { Inject, Injectable } from '@nestjs/common';
import { nextSnowflakeId } from '@common/utils/snowflake.util';
import { Xxx } from '../../domain/entities/xxx.entity';
import type { XxxRepositoryPort } from '../../domain/ports/xxx.repository.port';
import { CreateXxxCommand } from '../commands/create-xxx.command';
import { XXX_REPOSITORY_PORT } from '../di-tokens';

@Injectable()
export class CreateXxxUseCase {
  constructor(@Inject(XXX_REPOSITORY_PORT) private readonly xxxRepository: XxxRepositoryPort) {}

  // For entities that have NO slug — ID only
  async execute(command: CreateXxxCommand): Promise<Xxx> {
    const now = new Date();
    const xxx = new Xxx(
      nextSnowflakeId(),          // bigint — generated here, never inside the repository or the DB
      command.name,
      now,
      now,
    );
    return this.xxxRepository.create(xxx);
  }
}
```

With a slug:

```typescript
const base = toSlug(command.name) || `xxx-${id}`;
for (let attempt = 0; attempt < 3; attempt++) {
  try {
    return await this.xxxRepository.create(new Xxx(id, command.name, slugWithRandomSuffix(base), now, now));
  } catch (e) {
    if (!(e instanceof SlugTakenError) || attempt === 2) throw e;   // adapter translates P2002 on slug → SlugTakenError
  }
}
```

### JSON Serialization

BigInt is **not JSON-serializable** in JS. Always expose IDs as `string` in API responses.

**DB always stores `BIGINT` (8 bytes). Always serialize as Base10 decimal string in the API.**

```typescript
id.toString()   // → "694455946444804097"  (Base10 — the only format used)
```

> **Always use Base10 (`id.toString()`).** It is human-readable, debuggable, and the enterprise standard. Never expose raw `bigint` in JSON.

---

## 2. Slugs

### Rule
Slugs are **URL-safe human-readable identifiers** for public-facing routes. Mandatory for any resource that appears in a URL.

### Format Rules
- Lowercase alphanumeric + hyphens only
- Diacritics stripped (`Ôsló` → `oslo`)
- Max 200 characters
- Always ends with a **random suffix** — guarantees uniqueness without a sequential counter

### Utility Functions
**Location**: `src/common/utils/slug.util.ts`

```typescript
// ── Generation ──────────────────────────────────────────────
toSlug(name: string): string
// Normalize any string to a URL-safe slug base.
// "Acme Corp!" → "acme-corp"  |  "Ôsló" → "oslo"

slugWithRandomSuffix(baseSlug: string): string
// Append a crypto-safe 10-char alphanumeric suffix (PREFERRED).
// "acme-corp" → "acme-corp-k7x2m9p1ab"

slugWithSuffix(baseSlug: string, suffix: number): string
// Append a numeric counter suffix (fallback / legacy only).
// "acme-corp" + 2 → "acme-corp-2"

randomSlugSuffix(): string
// Generate a standalone random suffix string (10 chars, alphanumeric).
// Used internally; expose only when you need the raw suffix value.

// ── Validation ───────────────────────────────────────────────
isValidSlug(slug: string): boolean
// Returns true when slug matches /^[a-z0-9]+(?:-[a-z0-9]+)*$/ and is ≤ 200 chars.
// Use in controller pipes or @IsSlug() custom decorators to reject malformed slugs.
```









---

## 3. Slug Fallback Strategy

| Situation                       | Fallback                                         |
|---------------------------------|--------------------------------------------------|
| Name is blank or whitespace     | `"resource-{id}"` (e.g. `"shop-1234567890"`)    |
| Slug collision on create        | Retry with a new `slugWithRandomSuffix(base)`    |
| Slug collision on update        | Skip if collision belongs to same entity         |


---

## 4. Anti-Patterns

| ❌ Never Do                               | ✅ Correct Approach                              |
|-------------------------------------------|--------------------------------------------------|
| `id Int @id @default(autoincrement())`    | `id BigInt @id` — no default, set in use-case   |
| `id String @default(uuid())`             | `id BigInt @id` — Snowflake only                |
| Generate ID inside repository             | Always generate in use-case, pass to repository |
| Expose raw `bigint` in JSON              | Serialize as `string` in API response            |
| Use slug for PATCH / DELETE              | Use Snowflake ID for all mutations               |
| Re-slug on every update                   | Only regenerate when `name` field changes        |
| Sequential counter loop (`suffix++`)      | Retry with `slugWithRandomSuffix` (random)       |

---

## 5. Environment

```env
# One unique value per deployed instance (0–1023)
# Required in multi-instance / Kubernetes deployments to prevent ID collisions
SNOWFLAKE_MACHINE_ID=0
```

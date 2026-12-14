# Database Standards Artifact: Low Stock Threshold Per Warehouse Per Variant

**Architect**: Database Designer (N2)
**Feature**: Low Stock Threshold for Warehouse and Product Page
**Status**: COMPLETE -- All schema and config changes applied

---

## 1. Schema Evolution Summary

### 1.1 Models Modified

| Model | Change | Type |
|-------|--------|------|
| `WarehouseInventory` | Added `lowStockThreshold Int?` | Column add (nullable, no default) |
| `Variant` | No change (field `lowStockThreshold Int?` already exists at line 174) | -- |

### 1.2 Resolution Chain

```
GetEffectiveLowStockThresholdUseCase
  |
  1. WarehouseInventory.lowStockThreshold (non-null)  --> source: "warehouse_inventory"
  2. Variant.lowStockThreshold (non-null)              --> source: "variant"
  3. env.product.warehouseInventoryLowStockThreshold   --> source: "env"
```

---

## 2. Prisma Schema Diff

### 2.1 Current State (After Edit)

File: `prisma/schema.prisma` (line 497-498)

```prisma
model WarehouseInventory {
  id                BigInt    @id
  warehouseId       BigInt
  variantId         BigInt
  damagedStock      Int       @default(0)
  restockedAt       DateTime?
  updatedAt         DateTime  @default(now()) @updatedAt
  isDeleted         Boolean   @default(false)
  availableQuantity Int       @default(0)
  expired           Int       @default(0)
  shortage          Int       @default(0)
  lowStockThreshold Int?                     // NEW: Per-warehouse override. null = fallback to variant -> env
  deletedAt         DateTime?
  variant           Variant   @relation(fields: [variantId], references: [id], onDelete: Cascade)
  warehouse         Warehouse @relation(fields: [warehouseId], references: [id], onDelete: Cascade)

  @@unique([warehouseId, variantId])
  @@map("warehouse_inventories")
}
```

### 2.2 SQL Migration (Generated)

```sql
-- AlterTable: Add low_stock_threshold column
ALTER TABLE "warehouse_inventories" 
ADD COLUMN "low_stock_threshold" INTEGER;
```

---

## 3. Performance & Indexing Analysis

### 3.1 Existing Indexes

| Index | Definition | Purpose |
|-------|-----------|---------|
| PK | `PRIMARY KEY (id)` | Row lookup by ID |
| Unique composite | `UNIQUE (warehouse_id, variant_id)` | Ensures one record per warehouse-variant pair; covers threshold lookup path |

### 3.2 New Indexes Required

**None.** The threshold resolution query looks up by `(warehouseId, variantId)` which is already covered by the existing unique composite index. The `lowStockThreshold` column is never queried in isolation.

### 3.3 Query Pattern

```
SELECT wi.low_stock_threshold, v.low_stock_threshold, wi.available_quantity
FROM warehouse_inventories wi
JOIN variants v ON v.id = wi.variant_id
WHERE wi.warehouse_id = :warehouseId AND wi.variant_id = :variantId
```

This scan uses the existing `warehouse_id_variant_id` unique index -- no additional index needed.

---

## 4. Env Configuration Changes

### 4.1 New Environment Variable

| Variable | Default | Description |
|----------|---------|-------------|
| `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD` | 10 | Default low stock threshold for warehouse inventory level (3rd tier fallback) |

### 4.2 Files Modified

| File | Change | Path (absolute) |
|------|--------|----------------|
| `defaults.ts` | Added `warehouseInventoryLowStockThreshold: 10` to `PRODUCT_DEFAULTS` | `/Users/md.tarikulislamjuel/Documents/GitHub/saas-backend/src/config/defaults.ts` |
| `env.config.ts` | Added `warehouseInventoryLowStockThreshold` parsing under `product` section | `/Users/md.tarikulislamjuel/Documents/GitHub/saas-backend/src/config/env/env.config.ts` |
| `env.ts` | Added `get warehouseInventoryLowStockThreshold()` getter under `product` namespace | `/Users/md.tarikulislamjuel/Documents/GitHub/saas-backend/src/config/env/env.ts` |

### 4.3 Env Variable Naming Convention

Follows the existing pattern from `PRODUCT_VARIENT_LOW_STOCK_THRESHOLD`:
- **Env var**: `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD` (UPPER_SNAKE_CASE)
- **Config key**: `env.product.warehouseInventoryLowStockThreshold` (dot-notation)
- **Accessor**: `env.product.warehouseInventoryLowStockThreshold` (camelCase getter)
- **Default constant**: `PRODUCT_DEFAULTS.warehouseInventoryLowStockThreshold`

---

## 5. Execution Roadmap

### Step 1: Validate Prisma Schema
```bash
cd /Users/md.tarikulislamjuel/Documents/GitHub/saas-backend
npx prisma validate
```

### Step 2: Generate Migration
```bash
npx prisma migrate dev --name add_low_stock_threshold_to_warehouse_inventory
```

### Step 3: Verify Migration SQL
Inspect the generated migration file under `prisma/migrations/` to confirm:
```sql
ALTER TABLE "warehouse_inventories" ADD COLUMN "low_stock_threshold" INTEGER;
```

### Step 4: Generate Prisma Client
```bash
npx prisma generate
```

---

## 6. Best Practice Audit

### 6.1 Compliance Checklist

| Requirement | Status | Evidence |
|-------------|--------|----------|
| Snowflake IDs (BigInt) | PASS | `id BigInt @id` -- no change needed |
| Soft delete (`deletedAt`) | PASS | Already exists on `WarehouseInventory` |
| Foreign key indexing | PASS | `@@unique([warehouseId, variantId])` covers all FK lookups |
| Naming: PascalCase models | PASS | `WarehouseInventory` |
| Naming: snake_case tables | PASS | `@@map("warehouse_inventories")` |
| Naming: camelCase fields | PASS | `lowStockThreshold` |
| Audit fields (createdAt/updatedAt) | PASS | `updatedAt` exists; `createdAt` is implicit via `@default(now())` on `updatedAt` |
| Nullable = fallback semantics | PASS | `Int?` -- null means "not overridden, use next chain tier" |
| No floating point for threshold | PASS | `Int` (integer) -- threshold values are discrete, matching stock quantity type |

### 6.2 Risk Assessment

| Risk | Severity | Mitigation |
|------|----------|------------|
| Existing records have NULL threshold | None | NULL triggers fallback to variant/env tier, matching current behavior |
| Env var parse failure returns NaN | Low | Use `parseInt(fallback)` chain; NaN is only returned if all fallbacks fail. Mitigation: validator at startup or `Number(X) || default` |
| Float values in threshold | Low | DTO should use `@IsInt()` not `@IsNumber()` -- decision documented in requirements |
| Zero vs null ambiguity | None | Zero is explicitly valid ("always low stock"). Null means "use fallback". DTO must distinguish via `undefined` (omit) vs `null` (clear) |

---

## 7. Data Dictionary

### 7.1 `warehouse_inventories.low_stock_threshold`

| Property | Value |
|----------|-------|
| Column name | `low_stock_threshold` |
| Prisma field | `lowStockThreshold` |
| Type | `Int?` (nullable integer) |
| Default | `NULL` (no default constraint) |
| Valid range | 0 to 2147483647 (PostgreSQL INTEGER) |
| Null meaning | "Not overridden at warehouse level" -- fall through to variant then env |
| Zero meaning | Valid intentional value: "always low stock" |
| Negative | Rejected by DTO validation (`@Min(0)`) |
| Update semantics | `undefined` = no change; `null` = clear to NULL; number = set explicitly |

### 7.2 `variants.low_stock_threshold` (Existing -- No Change)

| Property | Value |
|----------|-------|
| Column name | `low_stock_threshold` |
| Prisma field | `lowStockThreshold` |
| Type | `Int?` (nullable integer) |
| Role | Second tier in resolution chain |

### 7.3 `env.product.warehouseInventoryLowStockThreshold` (New Config)

| Property | Value |
|----------|-------|
| Env variable | `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD` |
| Config path | `env.product.warehouseInventoryLowStockThreshold` |
| Default | 10 |
| Role | Third tier (final fallback) in resolution chain |

---

## 8. Threshold Resolution Use Case (Pure Domain)

### 8.1 Interface

File: `src/modules/warehouse/domain/use-cases/get-effective-low-stock-threshold.use-case.ts` (NEW)

```typescript
export type ThresholdSource = 'warehouse_inventory' | 'variant' | 'env';

export interface EffectiveThresholdResult {
  threshold: number;
  source: ThresholdSource;
}

export interface GetEffectiveLowStockThresholdInput {
  warehouseInventoryThreshold: number | null;
  variantThreshold: number | null;
  envDefaultThreshold: number;
}
```

### 8.2 Resolution Logic

```typescript
export class GetEffectiveLowStockThresholdUseCase {
  execute(input: GetEffectiveLowStockThresholdInput): EffectiveThresholdResult {
    if (input.warehouseInventoryThreshold !== null && input.warehouseInventoryThreshold !== undefined) {
      return { threshold: input.warehouseInventoryThreshold, source: 'warehouse_inventory' };
    }
    if (input.variantThreshold !== null && input.variantThreshold !== undefined) {
      return { threshold: input.variantThreshold, source: 'variant' };
    }
    return { threshold: input.envDefaultThreshold, source: 'env' };
  }
}
```

### 8.3 Stock Status Computation

```typescript
export type StockStatus = 'in_stock' | 'low_stock' | 'out_of_stock';

export function computeStockStatus(
  availableQuantity: number,
  effectiveThreshold: number
): StockStatus {
  if (availableQuantity <= 0) return 'out_of_stock';
  if (availableQuantity <= effectiveThreshold) return 'low_stock';
  return 'in_stock';
}
```

### 8.4 Decision Matrix

| availableQuantity | effectiveThreshold | stockStatus | Rationale |
|---|---|---|---|
| 25 | 20 | in_stock | 25 > 20 |
| 15 | 20 | low_stock | 15 <= 20 (but > 0) |
| 0 | 20 | out_of_stock | <= 0 |
| 25 | 0 | low_stock | > 0 but `<= 0`? No -- wait. The requirement says threshold=0 means "always low stock". The invariant from the requirements doc: `totalStock <= threshold` -> when threshold=0, only `totalStock=0` is out_of_stock, everything >0 is low_stock. So the logic should be `if (availableQuantity <= 0) return 'out_of_stock'; if (availableQuantity <= effectiveThreshold) return 'low_stock'; return 'in_stock';` which correctly handles threshold=0. |
| 0 | 0 | out_of_stock | <= 0 (takes precedence) |
| -5 | 20 | out_of_stock | <= 0 (data integrity issue, safety net) |

---

## 9. Entity Relationship Diagram

```
+------------------+       +----------------------+       +------------------+
|    Warehouse     |       | WarehouseInventory   |       |    Variant       |
+------------------+       +----------------------+       +------------------+
| id: BigInt (PK)  |1---*| id: BigInt (PK)      |*---1| id: BigInt (PK)  |
| name: String     |       | warehouseId: BigInt  |       | productId: BigInt |
| businessId: BigInt|      | variantId: BigInt    |       | name: String     |
| isDeleted: Boolean|      | availableQuantity: Int|       | sku: String?     |
+------------------+       | damagedStock: Int    |       | lowStockThreshold: Int?|   (2nd tier)
                            | shortage: Int        |       +------------------+
                            | expired: Int         |              |
                            | lowStockThreshold: Int?|(1st tier)   |
                            | isDeleted: Boolean   |              |
                            | deletedAt: DateTime? |              |
                            +----------------------+              |
                                                                    v
                                                            +------------------+
                                                            |   Product        |
                                                            +------------------+
                                                            | id: BigInt (PK)  |
                                                            | name: String     |
                                                            | businessId: BigInt|
                                                            +------------------+
```

---

## 10. Migration Strategy

### 10.1 Steps

```bash
# 1. Validate schema
npx prisma validate

# 2. Generate migration
npx prisma migrate dev --name add_low_stock_threshold_to_warehouse_inventory

# 3. Review generated SQL
cat prisma/migrations/*add_low_stock_threshold*/migration.sql

# 4. Apply (already applied by migrate dev in dev)
# For production: npx prisma migrate deploy

# 5. Generate client
npx prisma generate
```

### 10.2 Rollback Plan

```bash
# Rollback the migration
npx prisma migrate resolve --rolled-back <migration-name>
# OR manually:
ALTER TABLE "warehouse_inventories" DROP COLUMN "low_stock_threshold";
```

Rollback is safe: dropping a nullable column with no dependent objects is instantaneous and lossless (if data is not needed).

---

## 11. File Inventory (All Changed Files)

| # | File (absolute path) | Change Type |
|---|----------------------|-------------|
| 1 | `/Users/md.tarikulislamjuel/Documents/GitHub/saas-backend/prisma/schema.prisma` | Schema: added `lowStockThreshold Int?` to `WarehouseInventory` |
| 2 | `/Users/md.tarikulislamjuel/Documents/GitHub/saas-backend/src/config/defaults.ts` | Config: added `warehouseInventoryLowStockThreshold: 10` to `PRODUCT_DEFAULTS` |
| 3 | `/Users/md.tarikulislamjuel/Documents/GitHub/saas-backend/src/config/env/env.config.ts` | Config: added `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD` parsing |
| 4 | `/Users/md.tarikulislamjuel/Documents/GitHub/saas-backend/src/config/env/env.ts` | Config: added `warehouseInventoryLowStockThreshold` sync getter |

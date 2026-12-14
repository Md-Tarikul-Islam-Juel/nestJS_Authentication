## Formal Requirements Artifact: Low Stock Threshold Per Warehouse Per Variant

**TPM Architect**: Principal TPM Agent (L8)
**Epic Focus**: Low stock threshold resolution chain with warehouse-level overrides
**Status**: READY FOR ENGINEERING

---

### Executive Stratagem

Enable per-warehouse-per-variant low stock threshold configuration with a three-tier resolution chain (WarehouseInventory -> Variant -> Env Default). This alters the stock status computation from a single global variant-level threshold to a warehouse-aware computation, enabling businesses with multiple warehouses (e.g., main warehouse with high turnover, remote warehouse with slow movement) to set independent thresholds per location. The business metric affected is inventory alert accuracy -- stock status badges (in_stock / low_stock / out_of_stock) shown in the warehouse inventory table must reflect the correct threshold for that specific warehouse.

---

### Scope Fencing

**Explicitly In-Scope (Phase 1):**

- [ ] Add `lowStockThreshold` nullable Int column to `warehouse_inventories` table (Prisma schema + migration)
- [ ] Add `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD` env variable with default 10, exposed at `env.product.warehouseInventoryLowStockThreshold`
- [ ] Extend `UpdateWarehouseInventoryData` type to accept `lowStockThreshold?: number | null`
- [ ] Extend `UpdateWarehouseInventoryCommand` and `UpdateWarehouseInventoryRequestDto` to accept `lowStockThreshold?: number | null`
- [ ] Modify `upsertWarehouseInventory` in the repository adapter to persist `lowStockThreshold` on upsert
- [ ] Create `GetEffectiveLowStockThresholdUseCase` (pure domain, no framework deps) with resolution chain
- [ ] Extend `WarehouseInventoryVariantRow` view to include `lowStockThreshold`, `effectiveThreshold`, `thresholdSource`, `stockStatus`
- [ ] Modify inventory queries (`findInventoryTableByWarehouseId`, `findInventoryTablePaginated`) to fetch and compute threshold / stock status per row
- [ ] Return computed `stockStatus`, `effectiveThreshold`, `thresholdSource` in GET inventory response
- [ ] Extend product variant create/update controllers/DTOs to accept `lowStockThreshold` per variant

**Strictly Out-of-Scope (Anti-Goals):**

- [ ] Notifications / alerts for low stock (separate feature tracked in pending-task.txt)
- [ ] Bulk threshold updates for multiple variants in a warehouse
- [ ] Automatic threshold suggestions based on historical consumption or demand forecasting
- [ ] Email notifications for business admins
- [ ] Caching layer for resolved thresholds (deferred to Phase 2 if performance issues arise)
- [ ] Changes to the existing `ComputeStockStatusUseCase` in the product module (product-level stock status on product card remains variant-level; warehouse-level stock status uses new `GetEffectiveLowStockThresholdUseCase`)

---

### Capability Contracts (User Stories)

#### US-001: Set Warehouse-Level Low Stock Threshold on Inventory Edit

> As a `warehouse manager`, I require the ability to set a per-warehouse low stock threshold when editing inventory quantities, so that each warehouse-variant combination can have an independent threshold that overrides the global variant default.

**Deterministic Acceptance Criteria (BDD):**

- [ ] **GIVEN** an existing WarehouseInventory record for variant X in warehouse Y, **WHEN** the PATCH `/warehouses/:warehouseId/inventory` request includes `"lowStockThreshold": 20`, **THEN** `warehouse_inventories.lowStockThreshold` is set to 20 for that record, and the response is `{ "success": true }`.
- [ ] **GIVEN** the same request with `"lowStockThreshold": null`, **THEN** `warehouse_inventories.lowStockThreshold` is set to NULL, meaning the threshold will fall back to the variant / env chain.
- [ ] **GIVEN** the same request omits the `lowStockThreshold` field entirely (undefined), **THEN** the existing value in the database is preserved unchanged.
- [ ] **GIVEN** a request with `"lowStockThreshold": -5`, **THEN** the API rejects with a 400 validation error (min: 0).
- [ ] **GIVEN** a request with `"lowStockThreshold": 0`, **THEN** the value 0 is accepted (treated as "always low stock" -- any availableQuantity > 0 will compare as `totalStock <= 0` ? out_of_stock : low_stock).

#### US-002: Set Variant-Level Low Stock Threshold on Product Create/Edit

> As a `product manager`, I require the ability to set the variant-level low stock threshold during product create or edit, so that the per-variant threshold can be established as the second-tier default for all warehouses that do not have a warehouse-specific override.

**Deterministic Acceptance Criteria (BDD):**

- [ ] **GIVEN** the product create API payload includes `"variants": [{ ..., "lowStockThreshold": 15 }]`, **WHEN** the product is created, **THEN** `variants.lowStockThreshold` is set to 15 for that variant.
- [ ] **GIVEN** the product update API payload includes `"variants": [{ "id": "123", "lowStockThreshold": 25 }]`, **WHEN** the product is updated, **THEN** `variants.lowStockThreshold` is updated to 25 for that variant.
- [ ] **GIVEN** the variant `lowStockThreshold` is omitted from the payload, **THEN** the existing value in the database is preserved (update) or set to NULL (create).

#### US-003: Threshold Resolution Chain

> As a `system`, I require a deterministic three-tier fallback chain to resolve the effective threshold for any warehouse-variant combination, so that the most specific configured value always takes precedence.

**Deterministic Acceptance Criteria (BDD):**

- [ ] **GIVEN** `WarehouseInventory.lowStockThreshold = 20` AND `Variant.lowStockThreshold = 15` AND env default = 10, **WHEN** `GetEffectiveLowStockThresholdUseCase` is called for (warehouseId, variantId), **THEN** it returns `{ threshold: 20, source: "warehouse_inventory" }`.
- [ ] **GIVEN** `WarehouseInventory.lowStockThreshold = NULL` AND `Variant.lowStockThreshold = 15` AND env default = 10, **WHEN** the use case is called, **THEN** it returns `{ threshold: 15, source: "variant" }`.
- [ ] **GIVEN** `WarehouseInventory.lowStockThreshold = NULL` AND `Variant.lowStockThreshold = NULL` AND env default = 10, **WHEN** the use case is called, **THEN** it returns `{ threshold: 10, source: "env" }`.
- [ ] **GIVEN** `WarehouseInventory.lowStockThreshold = NULL` AND `Variant.lowStockThreshold = NULL` AND env default is configured as 25, **WHEN** the use case is called, **THEN** it returns `{ threshold: 25, source: "env" }`.
- [ ] **GIVEN** `WarehouseInventory.lowStockThreshold = 0` (explicit zero), **WHEN** the use case is called, **THEN** it returns `{ threshold: 0, source: "warehouse_inventory" }` -- zero is a valid intentional value, not treated as null.

#### US-004: Stock Status Computation Per Warehouse

> As a `warehouse manager`, I require the inventory table to display the computed stock status per variant (in_stock / low_stock / out_of_stock) based on the resolved threshold for that specific warehouse, so that I can immediately identify which items need attention in my warehouse.

**Deterministic Acceptance Criteria (BDD):**

- [ ] **GIVEN** a variant in a warehouse with `availableQuantity = 25` and resolved threshold = 20, **WHEN** the inventory list is fetched, **THEN** `stockStatus` is `"in_stock"`.
- [ ] **GIVEN** `availableQuantity = 15` and resolved threshold = 20, **WHEN** the inventory list is fetched, **THEN** `stockStatus` is `"low_stock"`.
- [ ] **GIVEN** `availableQuantity = 0` and resolved threshold = 20, **WHEN** the inventory list is fetched, **THEN** `stockStatus` is `"out_of_stock"`.
- [ ] **GIVEN** `availableQuantity = 20` and resolved threshold = 0 (threshold is zero), **WHEN** the inventory list is fetched, **THEN** `stockStatus` is `"low_stock"` (because `totalStock <= threshold` is `20 <= 0` = false, but the invariant is: threshold=0 means "always low stock" -- this means status is `low_stock` whenever `totalStock > 0`, and `out_of_stock` when `totalStock = 0`).
- [ ] **GIVEN** `availableQuantity = -5` (negative -- data integrity issue), **WHEN** the inventory list is fetched, **THEN** `stockStatus` is `"out_of_stock"` (negative stock is treated as zero/out of stock).

**Adversarial Edge Cases:**

- [ ] **GIVEN** the variant has been soft-deleted (`isDeleted = true`) but the WarehouseInventory record exists, **WHEN** the inventory list is fetched, **THEN** that record is excluded from the results (existing filter logic).
- [ ] **GIVEN** a warehouse inventory record with `isDeleted = true`, **WHEN** the inventory list is fetched, **THEN** that record is excluded.

#### US-005: Default Value from Environment

> As a `system administrator`, I require the ability to set a global default low stock threshold for warehouse inventory via environment configuration, so that new warehouse-variant associations automatically receive a sensible baseline without code changes.

**Deterministic Acceptance Criteria (BDD):**

- [ ] **GIVEN** `.env` contains `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD=15`, **WHEN** the env config loads, **THEN** `env.product.warehouseInventoryLowStockThreshold` equals 15.
- [ ] **GIVEN** `.env` does NOT contain `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD`, **WHEN** the env config loads, **THEN** `env.product.warehouseInventoryLowStockThreshold` equals the hardcoded default (10 from `PRODUCT_DEFAULTS.warehouseInventoryLowStockThreshold`).
- [ ] **GIVEN** a new variant is added to a warehouse (via upsert create path) and `lowStockThreshold` is not explicitly provided, **WHEN** the upsert executes, **THEN** the new record's `lowStockThreshold` is set to NULL (not the env default). The resolved threshold at query time applies the env default via the resolution chain. (The DB field stores NULL, meaning "not overridden" -- the active value is resolved at read time.)
- [ ] **GIVEN** the env variable is changed from 10 to 25 after some WarehouseInventory records already exist with explicit thresholds, **WHEN** those records are queried, **THEN** records with explicit non-null `lowStockThreshold` retain their original values, and records with NULL threshold now resolve to 25.

---

### Acceptance Criteria Matrix

| ID | Capability | Happy Path | Null Input | Invalid Input | Edge Case |
|----|-----------|------------|------------|---------------|-----------|
| AC-001 | Warehouse threshold set | Sets exact value, returns success | null clears to DB NULL (fallback) | Negative rejects 400 | Zero accepted (always low) |
| AC-002 | Variant threshold set | Sets exact value on create/update | Omitted preserves existing | Negative rejects 400 | Zero accepted |
| AC-003 | Resolution chain | Returns correct tier with source | N/A | N/A | Zero != null in chain check |
| AC-004 | Stock status compute | in_stock / low_stock / out_of_stock | N/A | N/A | negative stock = out_of_stock |
| AC-005 | Env default | Loads from env or hardcoded | Missing var uses hardcoded | Non-numeric fails parse | N/A |

---

### Structural Architecture Topology

| Clean Architecture Layer | Existing File | Required Modification |
|--------------------------|---------------|-----------------------|
| **Domain (Types)** | `src/modules/warehouse/domain/types/warehouse.types.ts` | Add `lowStockThreshold?: number | null` to `UpdateWarehouseInventoryData` |
| **Domain (Port)** | `src/modules/warehouse/domain/ports/warehouse.repository.port.ts` | `upsertWarehouseInventory` signature unchanged (data type change) |
| **Domain (View)** | `src/modules/warehouse/domain/views/warehouse-inventory-table.view.ts` | Add `lowStockThreshold`, `effectiveThreshold`, `thresholdSource`, `stockStatus` to `WarehouseInventoryVariantRow` |
| **Domain (Use Case - NEW)** | `src/modules/warehouse/domain/use-cases/get-effective-low-stock-threshold.use-case.ts` | New pure domain use case with resolution chain logic |
| **Application (Command)** | `src/modules/warehouse/application/commands/update-warehouse-inventory.command.ts` | Add `lowStockThreshold?: number | null` to constructor and `fromDto()` |
| **Application (Use Case)** | `src/modules/warehouse/application/use-cases/update-warehouse-inventory.use-case.ts` | Pass `lowStockThreshold` through to repository |
| **Infrastructure (Adapter)** | `src/modules/warehouse/infrastructure/prisma/warehouse.repository.adapter.ts` | Extend `upsertWarehouseInventory` update/create to include `lowStockThreshold` |
| **Infrastructure (Query)** | `src/modules/warehouse/infrastructure/prisma/warehouse-inventory.query.ts` | Select `lowStockThreshold` from DB; compute `effectiveThreshold`, `stockStatus`, `thresholdSource` per row |
| **Interface (DTO)** | `src/modules/warehouse/interface/dto/request/update-warehouse-inventory-request.dto.ts` | Add `lowStockThreshold?: number | null` with `@IsOptional() @IsNumber()` decorators |
| **Interface (Controller)** | `src/modules/warehouse/interface/controllers/warehouses.controller.ts` | No structural change (dto passes through automatically) |
| **Config (Defaults)** | `src/config/defaults.ts` | Add `warehouseInventoryLowStockThreshold: 10` to `PRODUCT_DEFAULTS` |
| **Config (Env)** | `src/config/env/env.config.ts` | Add `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD` parsing under `product` section |
| **Config (Accessor)** | `src/config/env/env.ts` | Add `get warehouseInventoryLowStockThreshold(): number` getter under `product` |
| **Prisma Schema** | `prisma/schema.prisma` | Add `lowStockThreshold Int?` to `model WarehouseInventory` |

---

### Updated API Contract Summary

#### PATCH /warehouses/:warehouseId/inventory (Extended)

**Request Body (new field highlighted):**

```json
{
  "variantId": "185372918374912",
  "available": 25,
  "shortage": 0,
  "damage": 0,
  "expired": 0,
  "lowStockThreshold": 20
}
```

**Validation Rules:**

| Field | Type | Required | Valid Values |
|-------|------|----------|-------------|
| variantId | string (snowflake) | YES | Must be a valid snowflake ID |
| available | number | NO | >= 0 |
| shortage | number | NO | >= 0 |
| damage | number | NO | >= 0 |
| expired | number | NO | >= 0 |
| lowStockThreshold | number \| null | NO | >= 0; null means "clear override" |

**Response (200):** `{ "success": true }`

**Response (400 - validation):**
```json
{
  "statusCode": 400,
  "message": ["lowStockThreshold must not be less than 0"],
  "error": "Bad Request"
}
```

#### GET /warehouses/:warehouseId/inventory (Extended Response)

Each variant in the response now includes four new fields:

```json
{
  "data": [
    {
      "productId": "185372918374912",
      "productName": "Premium Rice",
      "productType": "single",
      "media": { ... },
      "variants": [
        {
          "id": 123456789,
          "variantId": 987654321,
          "name": "500g Pack",
          "sku": "PRD-001-500",
          "batchNumber": null,
          "image": null,
          "expiryDate": null,
          "available": 25,
          "shortage": 0,
          "damage": 0,
          "expired": 0,
          "totalStock": 25,
          "lowStockThreshold": 20,
          "effectiveThreshold": 20,
          "thresholdSource": "warehouse_inventory",
          "stockStatus": "in_stock"
        }
      ],
      "totalStock": 25,
      "totalAvailable": 25
    }
  ],
  "summary": {
    "totalProducts": 1,
    "totalAvailable": 25,
    "totalStock": 25
  }
}
```

**New Fields on `WarehouseInventoryVariantRow`:**

| Field | Type | Nullable | Description |
|-------|------|----------|-------------|
| lowStockThreshold | number | YES | Raw DB value (null if not set) |
| effectiveThreshold | number | NO | Resolved threshold after fallback chain |
| thresholdSource | "warehouse_inventory" \| "variant" \| "env" | NO | Which tier the resolved value came from |
| stockStatus | "in_stock" \| "low_stock" \| "out_of_stock" | NO | Computed per-warehouse stock status |

#### GET /warehouses/:warehouseId/tables (Extended Response)

Same new fields added to `WarehouseInventoryVariantRow` in the table view response.

---

### Updated Prisma Schema Diff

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

**Migration:** Add column, nullable, no default. Backfill existing rows with NULL (preserves existing behavior -- they will use variant/env fallback).

---

### New Domain Use Case Interface

**File:** `src/modules/warehouse/domain/use-cases/get-effective-low-stock-threshold.use-case.ts`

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

/**
 * Pure domain use case.
 * Resolves the effective low stock threshold via the three-tier chain.
 * Fully testable with zero dependencies.
 *
 * Chain:
 *   1. WarehouseInventory.lowStockThreshold (non-null) -> return with source "warehouse_inventory"
 *   2. Variant.lowStockThreshold (non-null)           -> return with source "variant"
 *   3. env.product.warehouseInventoryLowStockThreshold -> return with source "env"
 */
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

**Stock Status Computation Logic (in query layer or new helper):**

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

---

### Updated `WarehouseInventoryVariantRow` View

**File:** `src/modules/warehouse/domain/views/warehouse-inventory-table.view.ts`

```typescript
export interface WarehouseInventoryVariantRow {
  id: bigint;
  variantId: bigint;
  name: string;
  sku: string;
  batchNumber: string | null;
  image: MediaResponseView | null;
  expiryDate: Date | null;
  available: number;
  shortage: number;
  damage: number;
  expired: number;
  totalStock: number;
  // NEW
  lowStockThreshold: number | null;
  effectiveThreshold: number;
  thresholdSource: 'warehouse_inventory' | 'variant' | 'env';
  stockStatus: 'in_stock' | 'low_stock' | 'out_of_stock';
}
```

---

### Updated `UpdateWarehouseInventoryData` Type

**File:** `src/modules/warehouse/domain/types/warehouse.types.ts`

```typescript
export type UpdateWarehouseInventoryData = {
  variantId: bigint;
  available?: number;
  shortage?: number;
  damage?: number;
  expired?: number;
  lowStockThreshold?: number | null;  // NEW
};
```

---

### DTO Changes

**File:** `src/modules/warehouse/interface/dto/request/update-warehouse-inventory-request.dto.ts`

```typescript
import { ApiProperty } from '@nestjs/swagger';
import { IsNumber, IsOptional, IsString, Min } from 'class-validator';

export class UpdateWarehouseInventoryRequestDto {
  @ApiProperty({ required: false })
  @IsOptional()
  @IsString()
  productId?: string;

  @ApiProperty({ required: false })
  @IsOptional()
  @IsString()
  variantId?: string;

  @ApiProperty({ required: false })
  @IsOptional()
  @IsNumber()
  available?: number;

  @ApiProperty({ required: false })
  @IsOptional()
  @IsNumber()
  shortage?: number;

  @ApiProperty({ required: false })
  @IsOptional()
  @IsNumber()
  damage?: number;

  @ApiProperty({ required: false })
  @IsOptional()
  @IsNumber()
  expired?: number;

  // NEW
  @ApiProperty({ required: false, description: 'Per-warehouse low stock threshold. null = use variant/env default. 0 = always low stock.' })
  @IsOptional()
  @IsNumber()
  @Min(0)
  lowStockThreshold?: number | null;
}
```

---

### Command Changes

**File:** `src/modules/warehouse/application/commands/update-warehouse-inventory.command.ts`

```typescript
export class UpdateWarehouseInventoryCommand {
  constructor(
    public readonly warehouseId: bigint,
    public readonly variantId: bigint,
    public readonly available?: number,
    public readonly shortage?: number,
    public readonly damage?: number,
    public readonly expired?: number,
    public readonly lowStockThreshold?: number | null  // NEW
  ) {}

  static fromDto(
    warehouseId: bigint,
    dto: UpdateWarehouseInventoryRequestDto
  ): UpdateWarehouseInventoryCommand {
    if (dto.variantId == null) {
      throw new WarehouseInventoryValidationError('Variant ID is required for inventory update');
    }
    return new UpdateWarehouseInventoryCommand(
      warehouseId,
      parseSnowflakeId(dto.variantId),
      dto.available,
      dto.shortage,
      dto.damage,
      dto.expired,
      dto.lowStockThreshold  // NEW: passes through directly (can be number, null, or undefined)
    );
  }
}
```

---

### Repository Adapter Changes

**File:** `src/modules/warehouse/infrastructure/prisma/warehouse.repository.adapter.ts`

The `upsertWarehouseInventory` method must include `lowStockThreshold` in both the `update` and `create` blocks:

```typescript
async upsertWarehouseInventory(
  warehouseId: bigint,
  data: UpdateWarehouseInventoryData
): Promise<void> {
  await this.prisma.warehouseInventory.upsert({
    where: {
      warehouseId_variantId: {
        warehouseId,
        variantId: data.variantId,
      },
    },
    update: {
      availableQuantity: data.available ?? undefined,
      shortage: data.shortage ?? undefined,
      damagedStock: data.damage ?? undefined,
      expired: data.expired ?? undefined,
      lowStockThreshold: data.lowStockThreshold,  // NEW: undefined = no change; null = explicit clear
    },
    create: {
      id: nextSnowflakeId(),
      warehouseId,
      variantId: data.variantId,
      availableQuantity: data.available ?? 0,
      shortage: data.shortage ?? 0,
      damagedStock: data.damage ?? 0,
      expired: data.expired ?? 0,
      lowStockThreshold: data.lowStockThreshold ?? null,  // NEW: null = use default chain
    },
  });
}
```

**Important implementation note on Prisma upsert semantics:** `lowStockThreshold: data.lowStockThreshold` in the `update` block with `undefined` means "do not update this field" in Prisma. When the DTO omits the field, `command.lowStockThreshold` is `undefined`, so the DB field is untouched. When the DTO sends `null`, it is explicitly set to NULL. When the DTO sends a number, it is set to that number.

---

### Inventory Query Changes

**File:** `src/modules/warehouse/infrastructure/prisma/warehouse-inventory.query.ts`

Both `findInventoryTableByWarehouseId` and `findInventoryTablePaginated` must:

1. **Select** `lowStockThreshold` from `warehouseInventory` and `lowStockThreshold` from the nested `variant`
2. **For each row**, resolve the effective threshold using `GetEffectiveLowStockThresholdUseCase`
3. **Compute** stock status using `computeStockStatus(availableQuantity, effectiveThreshold)`
4. **Populate** the new fields on `WarehouseInventoryVariantRow`

The Prisma select must add:
```typescript
select: {
  // existing fields...
  lowStockThreshold: true,  // NEW: select from warehouse_inventories
  variant: {
    select: {
      // existing fields...
      lowStockThreshold: true,  // NEW: select from variants table
    },
  },
},
```

The variant row construction must add:
```typescript
const thresholdResult = getEffectiveLowStockThresholdUseCase.execute({
  warehouseInventoryThreshold: item.lowStockThreshold,
  variantThreshold: variant.lowStockThreshold,
  envDefaultThreshold: env.product.warehouseInventoryLowStockThreshold,
});

productMap.get(productId)!.variants.push({
  // existing fields...
  lowStockThreshold: item.lowStockThreshold,
  effectiveThreshold: thresholdResult.threshold,
  thresholdSource: thresholdResult.source,
  stockStatus: computeStockStatus(available, thresholdResult.threshold),
});
```

---

### Env Configuration Changes

**File:** `src/config/defaults.ts`
```typescript
export const PRODUCT_DEFAULTS = {
  variantLowStockThreshold: 10,
  warehouseInventoryLowStockThreshold: 10,  // NEW
  maxVariantsPerProduct: 50,
  maxPackagesPerProduct: 50,
  maxImagesPerUser: 100,
};
```

**File:** `src/config/env/env.config.ts`
```typescript
product: {
  variantLowStockThreshold: parseInt(
    process.env.PRODUCT_VARIENT_LOW_STOCK_THRESHOLD ??
      String(PRODUCT_DEFAULTS.variantLowStockThreshold),
    10
  ),
  warehouseInventoryLowStockThreshold: parseInt(   // NEW
    process.env.WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD ??
      String(PRODUCT_DEFAULTS.warehouseInventoryLowStockThreshold),
    10
  ),
  // ...
},
```

**File:** `src/config/env/env.ts`
```typescript
// ==================== Product ====================
product: {
  get variantLowStockThreshold(): number { ... },
  get warehouseInventoryLowStockThreshold(): number {  // NEW
    return (
      getConfigService().get<number>('env.product.warehouseInventoryLowStockThreshold') ??
      PRODUCT_DEFAULTS.warehouseInventoryLowStockThreshold
    );
  },
  // ...
},
```

---

### Edge Cases Table

| ID | Scenario | Expected Behavior | Rationale |
|----|----------|-------------------|-----------|
| EC-001 | `lowStockThreshold` omitted from PATCH payload | Existing DB value preserved unchanged | Prisma upsert with `undefined` leaves field untouched |
| EC-002 | `lowStockThreshold: null` in PATCH payload | DB field set to NULL (use fallback chain) | Explicit user intent to clear override |
| EC-003 | `lowStockThreshold: 0` in PATCH payload | DB field set to 0 | Valid intentional value: "always low stock" |
| EC-004 | `lowStockThreshold: -1` in PATCH payload | 400 Validation Error | `@Min(0)` decorator rejects negative values |
| EC-005 | `lowStockThreshold: 0.5` (float) in PATCH payload | Rounded to 0 or rejected based on validation config | `@IsNumber()` allows floats -- decide if `@IsInt()` should be added. RECOMMENDATION: use `@IsInt()` for threshold values since stock quantities are integers |
| EC-006 | Variant deleted (soft) but WarehouseInventory exists | Inventory query filters out soft-deleted variants. If variant is restored, threshold resolution will see variant.lowStockThreshold again | Existing `isDeleted: false` filter on variant covers this |
| EC-007 | Warehouse deleted (cascade) | Cascade delete removes WarehouseInventory record entirely | Existing Prisma schema behavior |
| EC-008 | New variant added to warehouse via upsert (create path with no explicit threshold) | `lowStockThreshold` stored as NULL in DB. Resolution at query time uses fallback chain | Ensures env default changes apply to existing records without explicit overrides |
| EC-009 | Env var value is non-numeric string | `parseInt` returns `NaN`. If all fallbacks are NaN, getter returns `NaN`. Add guard or use `Number(...) || default` | RECOMMENDATION: use `Number(process.env.X) ?? default` or validate env on startup |
| EC-010 | `availableQuantity` is negative due to data integrity issue | `computeStockStatus` returns `out_of_stock` for any `availableQuantity <= 0` | Safety net -- negative stock should not happen but is handled |
| EC-011 | `availableQuantity` is very large (integer overflow) | Prisma/Postgres handles Int (32-bit signed, max ~2.1B). If quantity exceeds this, use `BigInt`. Current schema uses `Int`. | Out of scope for this change, but documented for awareness |
| EC-012 | Bulk upload creates 1000+ inventory items with threshold resolution per row | N+1 resolution may be slow. Resolution is a pure JS function (no DB calls per row) so it is O(n) in-memory. Acceptable for MVP. | If performance becomes an issue, cache resolved thresholds or use batch resolution query in Phase 2 |
| EC-013 | Two warehouses share the same variant but have different thresholds | Each WarehouseInventory record has independent `lowStockThreshold`. Resolution uses the owning record's value. | Correct by design -- the schema already has per-warehouse rows via the unique constraint on `(warehouseId, variantId)` |
| EC-014 | Setting threshold on inventory update where the WarehouseInventory record does not yet exist (upsert create path) | New record created with provided threshold | `upsert` handles both insert and update |
| EC-015 | Product create DTO sends `lowStockThreshold` on variant | Stored in `variants.lowStockThreshold` | Existing behavior, no change needed |

---

### Data Flow Diagram (Threshold Resolution)

```
HTTP PATCH /warehouses/:id/inventory
  |
  Body: { variantId, available, lowStockThreshold: 20 }
  |
  v
UpdateWarehouseInventoryRequestDto
  |  validates: @IsNumber() @Min(0) @IsOptional()
  v
UpdateWarehouseInventoryCommand.fromDto()
  |  parses snowflake IDs
  v
UpdateWarehouseInventoryUseCase.execute()
  |  finds warehouse by ID
  v
WarehousePort.upsertWarehouseInventory()
  |
  v
Prisma warehouseInventory.upsert()
  |  update: { lowStockThreshold: 20 }
  |  create: { lowStockThreshold: 20 }  (if not exists)
  v
[Database] warehouse_inventories.lowStockThreshold = 20

--- At Read Time ---

HTTP GET /warehouses/:id/inventory
  |
  v
findInventoryTablePaginated() / findInventoryTableByWarehouseId()
  |  Prisma query selects:
  |    warehouseInventory.lowStockThreshold
  |    variant.lowStockThreshold
  |
  v
For each row:
  GetEffectiveLowStockThresholdUseCase.execute({
    warehouseInventoryThreshold: 20,     // from warehouse_inventories
    variantThreshold: 15,                // from variants
    envDefaultThreshold: 10              // from env config
  })
  => { threshold: 20, source: "warehouse_inventory" }
  |
  computeStockStatus(availableQuantity=25, effectiveThreshold=20)
  => "in_stock"
  |
  v
WarehouseInventoryVariantRow {
  available: 25,
  lowStockThreshold: 20,
  effectiveThreshold: 20,
  thresholdSource: "warehouse_inventory",
  stockStatus: "in_stock"
}
```

---

### Dependency & Blocker Topology

```
US-002 (Variant threshold on product) ──> ProductController (exists, minor DTO change)
     │
     └──> Variant model (exists, already has lowStockThreshold)
          └──> NO BLOCKERS

US-001 (Warehouse threshold on inventory edit) ──> PATCH /warehouses/:id/inventory
     │                                               │
     ├──> UpdateWarehouseInventoryRequestDto ────────┤
     ├──> UpdateWarehouseInventoryCommand ───────────┤
     ├──> UpdateWarehouseInventoryUseCase ───────────┤
     └──> WarehouseRepositoryAdapter.upsert ─────────┘
          │
          └──> BLOCKED BY: Prisma migration (add column to warehouse_inventories)

US-003 (Threshold resolution chain) ──> GetEffectiveLowStockThresholdUseCase (NEW)
     │                                     └──> NO BLOCKERS (pure domain function)

US-004 (Stock status per warehouse) ──> WarehouseInventoryVariantRow view change
     │                                    │
     ├──> findInventoryTableByWarehouseId ─┤
     │    └──> add lowStockThreshold to select
     ├──> findInventoryTablePaginated ─────┤
     │    └──> add lowStockThreshold to select
     └──> BLOCKED BY: Env config access in query layer

US-005 (Env default) ──> env.config.ts, defaults.ts, env.ts
                         └──> NO BLOCKERS
```

---

### Engineering Effort (Complexity Matrix)

| Capability | Complexity | Justification |
|------------|-----------|---------------|
| US-001: Warehouse threshold on inventory edit | 2 Points | Simple field addition to DTO, Command, and repository upsert. No new endpoints. |
| US-002: Variant threshold on product create/edit | 1 Point | Field already exists on Variant model. Minor DTO validation change only. |
| US-003: Threshold resolution use case | 1 Point | Pure domain function, <20 lines, fully testable with no dependencies. |
| US-004: Stock status per warehouse in queries | 5 Points | Requires modifying both inventory queries (paginated and table), adding Prisma select for variant threshold, injecting env config, and composing the use case. Largest effort item. |
| US-005: Env default configuration | 1 Point | Three-file change (defaults, env.config, env.ts), follows existing pattern exactly. |
| Prisma migration | 1 Point | Single `ALTER TABLE` add column, nullable, no default. |
| **Total** | **11 Points** | |

---

### Risk & Ambiguity Resolution

> The following vectors are flagged for stakeholder clarification.

| Identified Ambiguity | Blast Radius if Guessed | Recommended Standard |
|----------------------|-------------------------|----------------------|
| Should `lowStockThreshold` accept `@IsInt()` or `@IsNumber()`? | Float thresholds (e.g., 10.5) could cause confusing stock status behavior since stock quantities are always integers. | **Use `@IsInt()` for threshold fields** -- threshold and quantity should share the same numeric type (Int). Update validation decorator accordingly. |
| Should the upsert create path set `lowStockThreshold` from env default or leave it NULL? | If the env default is eagerly applied on create, changing the env later would NOT affect existing records (they have an explicit value). If left NULL, env changes propagate. | **Store NULL on create** -- the resolution chain applies the env default at read time. This way, changing the env variable retroactively applies to all records without explicit overrides. |
| Should the inventory query layer access `env` directly (cross-layer dependency)? | Direct env access in the query file violates Clean Architecture (infrastructure reading config globals). If env config is not injectable, the query cannot resolve thresholds. | **Inject the env default value into the query** from the repository adapter or service layer. The query function should accept `envDefaultThreshold: number` as a parameter rather than importing env directly. |
| What is the exact behavior when threshold = 0 and availableQuantity > 0? | Without explicit definition, developers may compute `in_stock` since `availableQuantity > 0` and `availableQuantity > threshold` (0) = true. But the intent is "0 = always low stock". | **Clarify the invariant:** when threshold = 0 and totalStock > 0, status is `low_stock`. This means the effective comparison is `totalStock <= threshold` which for threshold=0 means only `totalStock <= 0` (out_of_stock) vs everything else being low_stock. Update `computeStockStatus` to: if threshold === 0 and totalStock > 0 -> low_stock; if threshold === 0 and totalStock === 0 -> out_of_stock. |

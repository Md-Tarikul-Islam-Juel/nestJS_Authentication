## Enterprise Task Decomposition Matrix

**Strategic Epic**: Low Stock Threshold Per Warehouse Per Variant
**Total Calculated Effort**: 20 Story Points
**Execution Velocity Target**: 2 Sprints

### Dependency Graph

```mermaid
graph TD
  %% Backend foundation
  B1[B1: Prisma Migration] --> B2
  B2[B2: Env Config - warehouseInventoryLowStockThreshold] --> B8
  B3[B3: Domain Types - Add lowStockThreshold to UpdateWarehouseInventoryData] --> B5
  B3 --> B6
  B4[B4: Domain View - Extend WarehouseInventoryVariantRow] --> B8
  B5[B5: Domain Use Case - GetEffectiveLowStockThresholdUseCase] --> B8
  B6[B6: DTO - Add lowStockThreshold to UpdateWarehouseInventoryRequestDto] --> B7
  B7[B7: Command - Add lowStockThreshold to UpdateWarehouseInventoryCommand] --> B9
  B8[B8: Inventory Query - Select threshold + compute stock status] --> B10
  B9[B9: Use Case - Pass lowStockThreshold through] --> B11
  B10[B10: Repository Adapter - Persist lowStockThreshold on upsert] --> B11
  B11[B11: Controller - Extend PATCH endpoint] --> B12
  B12[B12: Product Variant DTO - Add lowStockThreshold to create/update] --> B13
  B13[B13: Swagger - Update API docs] --> DONE

  %% Frontend dependency chain
  F1[F1: FE Domain Entity - Add threshold fields to WarehouseTableData] --> F4
  F2[F2: FE VariantData Interface - Add threshold fields] --> F4
  F2 --> F7
  F3[F3: FE API Service - Extend updateInventory payload] --> F5
  F4[F4: FE Warehouse Table - Add threshold/status columns] --> F7
  F5[F5: FE Edit Inventory Dialog - Add threshold field] --> F7
  F6[F6: FE StockStatusBadge Component - Create reusable badge] --> F4
  F6 --> F7
  F7[F7: FE Threshold Source Indicator - Add tooltip/icon] --> F8
  F8[F8: FE Product Create/Edit - Add threshold to variant form] --> F9
  F9[F9: FE Product Entity - Add lowStockThreshold field] --> F10
  F10[F10: FE Product Card - Display effective threshold] --> DONE

  %% Cross-project dependencies
  B6 -.-> F3
  B8 -.-> F1
  B12 -.-> F8
```

---

### Phase 0: Backend Foundation (Infrastructure & Domain)

#### TASK B-001: Run Prisma Migration -- Add `lowStockThreshold` column to warehouse_inventories

- **Layer**: Infrastructure (Prisma)
- **Effort**: 1 Point (XS)
- **File**: `prisma/schema.prisma`
- **Topography**: `prisma/schema.prisma` -> `prisma/migrations/`
- **Dependencies**: None
- **DoD**:
  - [ ] Add `lowStockThreshold Int?` to `model WarehouseInventory` in `prisma/schema.prisma`
  - [ ] Generate migration via `npx prisma migrate dev --name add-low-stock-threshold-to-warehouse-inventory`
  - [ ] Generated migration file committed
  - [ ] `prisma generate` runs successfully
  - [ ] Existing rows backfilled with NULL (no default)
  - [ ] Verify migration rollback works

#### TASK B-002: Add `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD` to Environment Configuration

- **Layer**: Domain (Config)
- **Effort**: 1 Point (XS)
- **Files**:
  - `src/config/defaults.ts`
  - `src/config/env/env.config.ts`
  - `src/config/env/env.ts`
- **Dependencies**: None
- **DoD**:
  - [ ] `PRODUCT_DEFAULTS.warehouseInventoryLowStockThreshold` added in `defaults.ts` with value `10`
  - [ ] `env.product.warehouseInventoryLowStockThreshold` added in `env.config.ts` with `parseInt` from `WAREHOUSE_INVENTORY_LOW_STOCK_THRESHOLD`
  - [ ] `get warehouseInventoryLowStockThreshold(): number` getter added under `env.product` in `env.ts`
  - [ ] Follows exact same pattern as existing `variantLowStockThreshold`

#### TASK B-003: Extend Domain Types -- Add `lowStockThreshold` to `UpdateWarehouseInventoryData`

- **Layer**: Domain
- **Effort**: 0.5 Point (XXS)
- **File**: `src/modules/warehouse/domain/types/warehouse.types.ts`
- **Dependencies**: None
- **DoD**:
  - [ ] Add `lowStockThreshold?: number | null` to `UpdateWarehouseInventoryData` type
  - [ ] Strict typing preserved (no `any`)

#### TASK B-004: Extend Domain View -- Add threshold and stockStatus fields to `WarehouseInventoryVariantRow`

- **Layer**: Domain
- **Effort**: 0.5 Point (XXS)
- **File**: `src/modules/warehouse/domain/views/warehouse-inventory-table.view.ts`
- **Dependencies**: None
- **DoD**:
  - [ ] Add `lowStockThreshold: number | null` to `WarehouseInventoryVariantRow`
  - [ ] Add `effectiveThreshold: number`
  - [ ] Add `thresholdSource: 'warehouse_inventory' | 'variant' | 'env'`
  - [ ] Add `stockStatus: 'in_stock' | 'low_stock' | 'out_of_stock'`

#### TASK B-005: Create `GetEffectiveLowStockThresholdUseCase` (Pure Domain Use Case)

- **Layer**: Domain
- **Effort**: 1 Point (S)
- **File**: `src/modules/warehouse/domain/use-cases/get-effective-low-stock-threshold.use-case.ts`
- **Dependencies**: None
- **DoD**:
  - [ ] Create `ThresholdSource` type: `'warehouse_inventory' | 'variant' | 'env'`
  - [ ] Create `EffectiveThresholdResult` interface: `{ threshold: number; source: ThresholdSource }`
  - [ ] Create `GetEffectiveLowStockThresholdInput` interface
  - [ ] Create `GetEffectiveLowStockThresholdUseCase` class with `execute(input)` method
  - [ ] Resolution chain: 1) warehouseInventoryThreshold (non-null) 2) variantThreshold (non-null) 3) envDefaultThreshold
  - [ ] Pure domain -- zero Angular/NestJS/Prisma/RxJS imports
  - [ ] Fully testable with no DI framework
  - [ ] Add spec file with tests covering all 5 BDD scenarios from US-003
  - [ ] Add `computeStockStatus(availableQuantity, effectiveThreshold)` exported helper function
  - [ ] `computeStockStatus`: returns `out_of_stock` when <= 0, `low_stock` when <= threshold, `in_stock` otherwise

### Phase 1: Backend Application & Infrastructure

#### TASK B-006: Extend `UpdateWarehouseInventoryRequestDto` with `lowStockThreshold`

- **Layer**: Interface (Presentation)
- **Effort**: 0.5 Point (XXS)
- **File**: `src/modules/warehouse/interface/dto/request/update-warehouse-inventory-request.dto.ts`
- **Dependencies**: [#B-003]
- **DoD**:
  - [ ] Add `@ApiProperty({ required: false })` for `lowStockThreshold`
  - [ ] Add `@IsOptional()`, `@IsInt()`, `@Min(0)` decorators (use @IsInt() per risk resolution -- floats rejected)
  - [ ] `lowStockThreshold?: number | null` type on the DTO property
  - [ ] Swagger docs updated

#### TASK B-007: Extend `UpdateWarehouseInventoryCommand` with `lowStockThreshold`

- **Layer**: Application
- **Effort**: 0.5 Point (XXS)
- **File**: `src/modules/warehouse/application/commands/update-warehouse-inventory.command.ts`
- **Dependencies**: [#B-006]
- **DoD**:
  - [ ] Add `public readonly lowStockThreshold?: number | null` to constructor
  - [ ] Pass `dto.lowStockThreshold` through in `fromDto()` method

#### TASK B-008: Extend Both Inventory Query Functions to Select Threshold and Compute Stock Status

- **Layer**: Infrastructure
- **Effort**: 5 Points (L)
- **File**: `src/modules/warehouse/infrastructure/prisma/warehouse-inventory.query.ts`
- **Dependencies**: [#B-004], [#B-005], [#B-002]
- **DoD**:
  - [ ] Import `GetEffectiveLowStockThresholdUseCase` and `computeStockStatus` from domain
  - [ ] Add `lowStockThreshold: true` to the Prisma select block in `findInventoryTableByWarehouseId`
  - [ ] Add `variant: { select: { lowStockThreshold: true } }` to the nested variant select
  - [ ] Same Prisma select changes in `findInventoryTablePaginated`
  - [ ] Accept `envDefaultThreshold: number` as parameter from caller (not direct env import -- Clean Architecture)
  - [ ] For each row, use `GetEffectiveLowStockThresholdUseCase` to resolve threshold
  - [ ] For each row, use `computeStockStatus` to compute status
  - [ ] Populate new fields: `lowStockThreshold`, `effectiveThreshold`, `thresholdSource`, `stockStatus`
  - [ ] Edge cases handled: negative stock = out_of_stock, threshold 0 with stock > 0 = low_stock
  - [ ] Both query functions return updated `WarehouseInventoryVariantRow` with all four new fields

#### TASK B-009: Extend `UpdateWarehouseInventoryUseCase` to Pass `lowStockThreshold`

- **Layer**: Application
- **Effort**: 0.5 Point (XXS)
- **File**: `src/modules/warehouse/application/use-cases/update-warehouse-inventory.use-case.ts`
- **Dependencies**: [#B-007]
- **DoD**:
  - [ ] Pass `lowStockThreshold: command.lowStockThreshold` in the upsert data object
  - [ ] Ensure `undefined` means "do not update" (preserved behavior) and `null` means "clear override"

#### TASK B-010: Extend `upsertWarehouseInventory` in Repository Adapter

- **Layer**: Infrastructure
- **Effort**: 1 Point (S)
- **File**: `src/modules/warehouse/infrastructure/prisma/warehouse.repository.adapter.ts`
- **Dependencies**: [#B-003], [#B-001]
- **DoD**:
  - [ ] In `update` block add: `lowStockThreshold: data.lowStockThreshold`
  - [ ] In `create` block add: `lowStockThreshold: data.lowStockThreshold ?? null`
  - [ ] Prisma upsert semantics preserved: `undefined` skips field, `null` clears it, number sets it
  - [ ] Same changes applied to `TransactionScopedWarehouseRepositoryAdapter` inner class
  - [ ] Pass `env.product.warehouseInventoryLowStockThreshold` to the inventory query functions from repository adapter (not from query layer directly)

#### TASK B-011: Wire Up Controller -- No Structural Changes Required

- **Layer**: Interface (Presentation)
- **Effort**: 0 Point (Verification)
- **File**: `src/modules/warehouse/interface/controllers/warehouses.controller.ts`
- **Dependencies**: [#B-009], [#B-010]
- **DoD**:
  - [ ] Verify `updateWarehouseInventory` method passes dto correctly (no controller changes needed -- dto flows through automatically)
  - [ ] Verify `getWarehouseInventory` and `getWarehouseInventoryTable` endpoints return new threshold fields

#### TASK B-012: Extend Product Variant DTOs to Accept `lowStockThreshold` on Create/Update

- **Layer**: Interface (Presentation)
- **Effort**: 1 Point (S)
- **Files**:
  - `src/modules/product/interface/dto/request/create-product-request.dto.ts`
  - `src/modules/product/interface/dto/request/update-product-request.dto.ts`
- **Dependencies**: None
- **DoD**:
  - [ ] Add `@IsOptional() @IsInt() @Min(0) lowStockThreshold?: number | null` to `CreateVariantRequestDto`
  - [ ] Add `@IsOptional() @IsInt() @Min(0) lowStockThreshold?: number | null` to the variant DTO in update request
  - [ ] Add `@ApiProperty` decorators for Swagger documentation
  - [ ] Verify the existing product create/update use cases already pass variant data through to repository (no changes needed in application layer since variant fields are spread generically)

#### TASK B-013: Update Swagger API Documentation

- **Layer**: Interface (Documentation)
- **Effort**: 0.5 Point (XXS)
- **File**: `src/modules/warehouse/interface/swagger/warehouse.swagger.ts`
- **Dependencies**: [#B-006]
- **DoD**:
  - [ ] Update `updateWarehouseInventory` swagger to document `lowStockThreshold` field
  - [ ] Update `getWarehouseInventory` response swagger to document `effectiveThreshold`, `thresholdSource`, `stockStatus`
  - [ ] Ensure all new fields are annotated in Swagger schemas

### Phase 2: Frontend Domain & Application

#### TASK F-001: Add Low Stock Threshold Fields to Warehouse Domain Entity

- **Layer**: Domain
- **Effort**: 0.5 Point (XXS)
- **File**: `src/app/features/warehouse/domain/entities/warehouse.entity.ts` (frontend)
- **Dependencies**: None
- **DoD**:
  - [ ] Add `lowStockThreshold?: number | null` to `WarehouseTableData`
  - [ ] Add `effectiveThreshold: number`
  - [ ] Add `thresholdSource: 'warehouse_inventory' | 'variant' | 'env'`
  - [ ] Add `stockStatus: 'in_stock' | 'low_stock' | 'out_of_stock'`

#### TASK F-002: Add Low Stock Threshold Fields to `VariantData` and `ProductGroup` Interfaces

- **Layer**: Presentation (Local Types)
- **Effort**: 0.5 Point (XXS)
- **File**: `src/app/features/warehouse/presentation/pages/warehouse-table/warehouse-table.component.ts` (frontend)
- **Dependencies**: None
- **DoD**:
  - [ ] Add `lowStockThreshold?: number | null` to `VariantData` interface at top of file
  - [ ] Add `effectiveThreshold?: number`
  - [ ] Add `thresholdSource?: 'warehouse_inventory' | 'variant' | 'env'`
  - [ ] Add `stockStatus?: 'in_stock' | 'low_stock' | 'out_of_stock'`
  - [ ] Ensure all four new fields are mapped in the `buildModernTableData()` and `loadWarehouseData()` methods

#### TASK F-003: Extend Frontend Inventory API Payload with `lowStockThreshold`

- **Layer**: Infrastructure
- **Effort**: 0.5 Point (XXS)
- **Files**:
  - `src/app/features/warehouse/infrastructure/api/warehouse.service.ts` (frontend)
  - `src/app/features/warehouse/infrastructure/api/warehouse-table.service.ts` (frontend)
- **Dependencies**: None
- **DoD**:
  - [ ] Add `lowStockThreshold?: number | null` to the `updateInventory` method's input type
  - [ ] Pass through in the PATCH request body
  - [ ] No other structural changes needed -- payload is already a generic object

#### TASK F-004: Add Threshold-Status Related Columns to Warehouse Inventory Table

- **Layer**: Presentation
- **Effort**: 3 Points (M)
- **File**: `src/app/features/warehouse/presentation/pages/warehouse-table/warehouse-table.component.ts` (frontend)
- **Dependencies**: [#F-001], [#F-002], [#F-006]
- **DoD**:
  - [ ] Add `stockStatus` column to `modernTableColumns` array with type `custom` using `StockStatusBadgeComponent`
  - [ ] Add `effectiveThreshold` column showing resolved threshold value
  - [ ] Add `thresholdSource` column with source indicator (icon/tooltip showing warehouse/variant/env)
  - [ ] Update `buildModernTableData()` to populate new fields from API response
  - [ ] Update `loadWarehouseData()` to map `lowStockThreshold`, `effectiveThreshold`, `thresholdSource`, `stockStatus` from API response to local VariantData
  - [ ] Column widths adjusted to accommodate new columns (table may need horizontal scroll or column reduction)
  - [ ] `trackBy` used for all `*ngFor` loops (existing pattern)

#### TASK F-005: Add Low Stock Threshold Field to Edit Inventory Dialog

- **Layer**: Presentation
- **Effort**: 2 Points (S)
- **File**: `src/app/features/warehouse/presentation/pages/warehouse-table/edit-inventory-dialog/edit-inventory-dialog.component.ts` (frontend)
- **Dependencies**: [#F-003]
- **DoD**:
  - [ ] Add `lowStockThreshold?: number | null` to `EditInventoryDialogData` interface
  - [ ] Add `lowStockThreshold?: number | null` to `EditInventoryDialogResult` interface
  - [ ] Add `variantThreshold?: number | null` (for "use variant default" display)
  - [ ] Add `envThreshold?: number` (for display)
  - [ ] Template updated to show "Low Stock Threshold" input field
  - [ ] Add "Use variant default" checkbox -- when checked, sends `lowStockThreshold: null`
  - [ ] Show current variant default threshold value next to checkbox
  - [ ] Validate `value >= 0` (negative rejected)
  - [ ] On submit, pass `lowStockThreshold` through dialog result
  - [ ] Wire the calling component (`warehouse-table.component.ts`) to pass `lowStockThreshold` in the `updateInventory` API call

#### TASK F-006: Create `StockStatusBadgeComponent` (Reusable Presentational Component)

- **Layer**: Presentation (Shared)
- **Effort**: 1 Point (S)
- **File**: `src/app/shared/components/ui/stock-status-badge/stock-status-badge.component.ts` (frontend, new)
- **Dependencies**: None
- **DoD**:
  - [ ] Create new standalone component in shared/ui
  - [ ] `@Input() status: 'in_stock' | 'low_stock' | 'out_of_stock'`
  - [ ] `@Input() showIcon: boolean = true`
  - [ ] `@Input() showLabel: boolean = true`
  - [ ] Template renders colored badge: green for in_stock, amber for low_stock, red for out_of_stock
  - [ ] Material icons: check_circle, warning, cancel
  - [ ] Labels: "In Stock", "Low Stock", "Out of Stock"
  - [ ] OnPush change detection
  - [ ] Export via barrel in `src/app/shared/index.ts`

#### TASK F-007: Add Threshold Source Indicator (Tooltip/Icon)

- **Layer**: Presentation
- **Effort**: 1 Point (S)
- **File**: `src/app/features/warehouse/presentation/pages/warehouse-table/warehouse-table.component.ts` (frontend) + template
- **Dependencies**: [#F-002]
- **DoD**:
  - [ ] Add visual indicator showing threshold source per variant row
  - [ ] For `warehouse_inventory` source: show warehouse icon + tooltip "Warehouse override"
  - [ ] For `variant` source: show variant icon + tooltip "Variant default"
  - [ ] For `env` source: show settings icon + tooltip "System default"
  - [ ] Tooltip implemented with Material Tooltip (`matTooltip`)
  - [ ] Source indicator displayed next to the effective threshold value in the table

#### TASK F-008: Add `lowStockThreshold` Field to Product Create/Edit Variant Form

- **Layer**: Presentation
- **Effort**: 3 Points (M)
- **Files**:
  - Frontend product create/edit components (find and extend variant sections)
- **Dependencies**: None (works independently)
- **DoD**:
  - [ ] Find the product create/edit variant form component(s)
  - [ ] Add "Low Stock Threshold" input field per variant row
  - [ ] Field is optional (number or empty)
  - [ ] Show helper text: "Used as default when adding to warehouses. Leave empty for system default."
  - [ ] Validate: must be non-negative integer if provided
  - [ ] Pass `lowStockThreshold` in the variant payload when creating/updating product
  - [ ] Handle both create and update flows

#### TASK F-009: Add `lowStockThreshold` to Frontend Product Entity

- **Layer**: Domain
- **Effort**: 0.5 Point (XXS)
- **File**: Frontend product entity (find and extend)
- **Dependencies**: None
- **DoD**:
  - [ ] Add `lowStockThreshold?: number | null` to product entity interface (if variant-level)
  - [ ] Ensure consumer components can access variant-level threshold

#### TASK F-010: Display Effective Threshold in Product Card Component

- **Layer**: Presentation
- **Effort**: 1 Point (S)
- **File**: Frontend product card component (find and extend)
- **Dependencies**: [#F-009]
- **DoD**:
  - [ ] Show effective low stock threshold value on the product card
  - [ ] Display stock status badge using `StockStatusBadgeComponent`
  - [ ] Show threshold source indicator
  - [ ] Product-level stock status remains computed from variant-level threshold (no warehouse awareness on product card per scope fencing)

---

### Acceptance Criteria Traceability Matrix

| AC ID | Capability | Covered By |
|-------|-----------|------------|
| AC-001 | Warehouse threshold set | B-006, B-007, B-009, B-010 |
| AC-002 | Variant threshold set | B-012, F-008 |
| AC-003 | Resolution chain | B-005 |
| AC-004 | Stock status compute | B-005 (computeStockStatus), B-008 |
| AC-005 | Env default | B-002 |

### Risk Register

| Risk | Impact | Mitigation | Owner |
|------|--------|-----------|-------|
| Float threshold values causing ambiguous stock status | Medium | Use `@IsInt()` instead of `@IsNumber()` on DTO validation | Backend |
| Direct env import in query layer violates Clean Architecture | Medium | Pass `envDefaultThreshold` as parameter from repository adapter | Backend |
| Threshold=0 with stock>0 incorrectly showing in_stock | High | Document explicit check: when threshold=0 and totalStock>0, status is low_stock | Domain |
| N+1 threshold resolution for 1000+ inventory rows | Low | Resolution is pure JS in-memory (O(n)), acceptable for MVP | Backend |
| Frontend table layout breaks with new columns | Medium | Responsive column width management; horizontal scroll fallback | Frontend |

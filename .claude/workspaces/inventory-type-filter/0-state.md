# Pipeline State — Inventory Table Type Filter

## Status: ✅ DELIVERED

## Feature
Inventory Table — Filter by Product Type (tabs: All, Single, Addon, Package, Variant)

## Files Modified

### Backend (7 files)

| File | Change |
|------|--------|
| `warehouse-inventory.query.ts` | Added `productType` param to `findInventoryTablePaginated()`, applied DB-level Prisma filter |
| `warehouse.repository.port.ts` | Added `productType` to `findInventoryPaginated()` interface |
| `warehouse.repository.adapter.ts` | Added `productType` to both `findInventoryPaginated()` methods (main + tx-scoped) |
| `get-warehouse-inventory-paginated.use-case.ts` | Added `productType` param, forwarded to port |
| `get-warehouse-inventory-table.query.ts` | Added `productType` to `GetWarehouseInventoryPaginatedQuery` DTO + factory |
| `warehouse.service.ts` | Added `productType` param, forwarded to use case |
| `warehouses.controller.ts` | Added `@Query('productType')`, `@ApiQuery` swagger, forwarded to service |

### Frontend (6 files)

| File | Change |
|------|--------|
| `warehouse.service.ts` | Added `productType` param + fixed return type to include `summary` |
| `warehouse-table.service.ts` | Accepted and forwarded `productType` |
| `warehouse-table.usecase.ts` | Accepted and forwarded `productType` |
| `warehouse-table.component.ts` | Added `productTypeTabs`, `activeProductTypeTab`, `onProductTypeTabClick()`, `getProductTypeTabCount()`, updated `loadWarehouseData()` |
| `warehouse-table.component.html` | Added tab bar with `@for` loop |
| `warehouse-table.component.scss` | Added `.inventory-toolbar`, `.status-tab-bar`, `.status-tab` styles |

## Architecture Verdict

- ✅ **Backend**: Clean Architecture — controller → service → use case → port → Prisma query
- ✅ **Frontend**: Presentation → Application → Domain ← Infrastructure (Dependency Inversion maintained)
- ✅ **DB-level filtering**: `productType` is a stored DB column, filtered in Prisma `where` clause (not in-memory)
- ✅ **Swagger**: `@ApiQuery` decorator added for documentation
- ✅ **No breaking changes**: `productType` is optional; backward compatible
- ✅ **TypeScript**: Both backend and frontend compile clean

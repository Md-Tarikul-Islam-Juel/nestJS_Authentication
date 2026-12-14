## Commit Message

```
fix(warehouse): use correct DB table names in raw SQL count query

Raw SQL in findInventoryTablePaginated() used wrong table references:
- "variant" instead of "variants"
- "product" instead of "products"

The Prisma @@map directives rename the underlying PG tables to plural forms,
but $queryRaw bypasses the ORM mapper and hits the DB directly.

Fix: update FROM clause to use actual table names (warehouse_inventories,
variants, products) matching the schema mappings.
```

### Analysis

| Field | Value |
|-------|-------|
| Type | fix |
| Scope | warehouse |
| Breaking | No |
| Files Changed | 1 |
| Layers Affected | Infrastructure (Prisma query) |

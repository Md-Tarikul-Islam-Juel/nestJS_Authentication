# Tasks — Customer Order Count

## Prerequisites
- [x] Requirements gathered (Requirment.md)
- [x] No schema changes needed (uses Prisma `_count`)

## Customer Module — orderCount Field

- [ ] **C1**: Add `orderCount` property to `Customer` entity class
- [ ] **C2**: Add `_count` to all Prisma queries in `CustomerPrismaRepository`
- [ ] **C2b**: Add `_count` to all Prisma queries in `TransactionScopedCustomerRepository`
- [ ] **C3**: Map `_count.orders` → `orderCount` in `CustomerPrismaMapper.toDomain()`
- [ ] **C4**: Add `orderCount` to `CustomerResponseMapperInput` type
- [ ] **C5**: Add `orderCount` to `CustomerMapper.toResponse()`

## Order Module — GET orders/customer/:customerId

- [ ] **O1**: Add `findByCustomerIdPaginated()` to `OrderPort` interface
- [ ] **O2**: Implement `findByCustomerIdPaginated()` in `OrderRepositoryAdapter`
- [ ] **O2b**: Implement `findByCustomerIdPaginated()` in `TransactionScopedOrderRepository`
- [ ] **O3**: Create `GetOrdersByCustomerPaginatedUseCase`
- [ ] **O4**: Add `getOrdersByCustomerPaginated()` to `OrderService`
- [ ] **O5**: Add `GET customer/:customerId` endpoint to `OrderController`
- [ ] **O6**: Add swagger docs for the new endpoint

## Verification

- [ ] **V1**: Run `npm run test` — all tests pass
- [ ] **V2**: Code Review — verify Clean Architecture compliance

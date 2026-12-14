---
name: repository
description: Repository patterns - port interfaces and Prisma adapter implementation for NestJS Clean Architecture
---

# Repository Pattern

Repository pattern - data access abstraction with ports and adapters.

## Flow

```
UseCase → Repository Port (domain/ports) → Repository Adapter (infrastructure/prisma) → PostgreSQL
```

## Repository Port (Interface)

```typescript
// domain/ports/user.repository.port.ts
export interface UserRepositoryPort {
  // Create
  create(user: User): Promise<User>;

  // Read
  findById(id: bigint): Promise<User | null>;
  findByEmail(email: string): Promise<User | null>;

  // Pagination (domain filter type, not Prisma)
  findPaginated(filter: UserListFilter, page: PageRequest): Promise<{ data: User[]; total: number }>;

  // Update
  update(user: User): Promise<User>;

  // Delete (soft)
  softDelete(id: bigint): Promise<void>;

  // Transactions
  withTx(tx: TransactionHandle): UserRepositoryPort;
}
```

## Repository Adapter (Implementation)

All queries live in one abstract base that runs against `db` — the root Prisma client or a transaction client — so tx-scoped and normal repositories share one implementation.

```typescript
// infrastructure/prisma/user.repository.adapter.ts
abstract class UserRepositoryBase implements UserRepositoryPort {
  constructor(protected readonly db: Prisma.TransactionClient) {}

  withTx(tx: TransactionHandle): UserRepositoryPort {
    return new TxUserRepositoryAdapter(tx as Prisma.TransactionClient);
  }

  async create(user: User): Promise<User> {
    const row = await this.db.user.create({ data: UserPrismaMapper.toPersistence(user) });
    return UserPrismaMapper.toDomain(row);
  }

  async findById(id: bigint): Promise<User | null> {
    const row = await this.db.user.findFirst({ where: { id, deletedAt: null } });
    return row ? UserPrismaMapper.toDomain(row) : null;
  }

  async findByEmail(email: string): Promise<User | null> {
    // email is already normalized by the Email value object
    const row = await this.db.user.findFirst({ where: { email, deletedAt: null } });
    return row ? UserPrismaMapper.toDomain(row) : null;
  }

  async findPaginated(filter: UserListFilter, page: PageRequest): Promise<{ data: User[]; total: number }> {
    const where: Prisma.UserWhereInput = { deletedAt: null, ...(filter.status && { status: filter.status }) };

    const [rows, total] = await Promise.all([
      this.db.user.findMany({ where, skip: page.offset, take: page.limit, orderBy: { id: 'desc' } }),
      this.db.user.count({ where }),
    ]);

    return { data: rows.map(UserPrismaMapper.toDomain), total };
  }

  async update(user: User): Promise<User> {
    const row = await this.db.user.update({
      where: { id: user.id, deletedAt: null },
      data: UserPrismaMapper.toPersistence(user),
    });
    return UserPrismaMapper.toDomain(row);
  }

  async softDelete(id: bigint): Promise<void> {
    await this.db.user.update({ where: { id }, data: { deletedAt: new Date() } });
  }
}

/** Root adapter injected by Nest (shared Prisma client). */
@Injectable()
export class UserRepositoryAdapter extends UserRepositoryBase {
  constructor(prisma: PrismaService) {
    super(prisma);
  }
}

/** Every operation bound to the given transaction client. */
class TxUserRepositoryAdapter extends UserRepositoryBase {}
```

## Transactions

The use case opens the transaction through the `UnitOfWorkPort` and binds repositories with `withTx(tx)`. Repositories **never** call `$transaction` themselves (see `skill-nestjs-database-standards` §4).

## Repository Naming

| Type    | Pattern                           | Example                 |
| ------- | --------------------------------- | ----------------------- |
| Port    | `<entity>.repository.port.ts`     | `UserRepositoryPort`    |
| Adapter | `<entity>.repository.adapter.ts`  | `UserRepositoryAdapter` |
| Mapper  | `<entity>.prisma.mapper.ts`       | `UserPrismaMapper`      |

## Best Practices

1. **CRUD Operations** - Create, Read, Update, (soft) Delete.
2. **Query Building** - Prisma `where` objects are built **inside** the adapter from domain filter types.
3. **Pagination** - `skip/take` with the same `where` for `findMany` and `count`.
4. **Transactions** - `withTx(tx)` binding; the UoW owns the transaction.
5. **No Business Logic** - Pure data access.
6. **Port/Adapter** - Port in `domain/ports/`, adapter in `infrastructure/prisma/`.
7. **Mappers** - Every row passes through `UserPrismaMapper`.
8. **Soft Delete** - `deletedAt: null` in every read/update `where`.

## Do's and Don'ts

| Do                           | Don't                                        |
| ---------------------------- | -------------------------------------------- |
| ✅ Use ports (interfaces)    | ❌ Inject concrete implementations           |
| ✅ Return entities to domain | ❌ Return raw database objects               |
| ✅ Use mappers               | ❌ Mix data formats                          |
| ✅ `withTx(tx)` for transactions | ❌ `$transaction` inside a repository    |
| ✅ Use pagination            | ❌ Return unlimited data                     |
| ✅ Filter soft-deleted rows  | ❌ Forget `deletedAt: null`                  |
| ✅ Use async/await           | ❌ Use callbacks                             |

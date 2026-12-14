---
name: repository
description: Repository patterns - port interface and Prisma adapter with transaction support for NestJS Clean Architecture
---

# Repository Pattern

Data access behind a port. The adapter is the only place (with the Prisma mapper) that touches Prisma.

## Flow

```
UseCase → UserRepositoryPort (domain) → UserRepositoryAdapter (infrastructure) → Prisma → PostgreSQL
```

## Location
- Port: `src/modules/{module}/domain/ports/{entity}.repository.port.ts`
- Adapter: `src/modules/{module}/infrastructure/prisma/{entity}.repository.adapter.ts`
- Mapper: `src/modules/{module}/infrastructure/prisma/{entity}.prisma.mapper.ts`

## Repository Port

```typescript
// domain/ports/user.repository.port.ts
export interface UserRepositoryPort {
  findByEmail(email: Email): Promise<User | null>;
  findByEmailString(email: string): Promise<User | null>;
  findById(id: number): Promise<User | null>;
  save(user: User): Promise<User>;
  update(user: User): Promise<User>;
  delete(id: number): Promise<void>;                // soft delete (sets deletedAt)
  updatePassword(id: number, hashedPassword: string): Promise<User>;
  updateVerificationStatus(id: number, verified: boolean): Promise<User>;
  withTx(tx: TransactionHandle): UserRepositoryPort;
}
```

## Repository Adapter

All queries live in one abstract base that runs against `db` — either the root Prisma client or a transaction client — so tx-scoped and normal repositories share one implementation.

```typescript
// infrastructure/prisma/user.repository.adapter.ts
abstract class PrismaUserRepositoryBase implements UserRepositoryPort {
  constructor(protected readonly db: Prisma.TransactionClient) {}

  withTx(tx: TransactionHandle): UserRepositoryPort {
    return new TransactionScopedUserRepository(tx as Prisma.TransactionClient);
  }

  async findById(id: number): Promise<User | null> {
    const row = await this.db.user.findFirst({where: {id, deletedAt: null}});   // soft delete filter
    return row ? UserPrismaMapper.toDomain(row) : null;
  }

  async updatePassword(id: number, hashedPassword: string): Promise<User> {
    const row = await this.db.user.update({
      where: {id, deletedAt: null},
      data: {password: hashedPassword, isForgetPassword: false}
    });
    return UserPrismaMapper.toDomain(row);
  }
}

/** Root repository injected by Nest (shared Prisma client). */
@Injectable()
export class UserRepositoryAdapter extends PrismaUserRepositoryBase {
  constructor(prisma: PrismaService) {
    super(prisma);
  }
}

/** Every operation bound to the given transaction client. */
class TransactionScopedUserRepository extends PrismaUserRepositoryBase {}
```

## Transactions (Unit of Work)

```typescript
// use case — the UoW opens the transaction, the repository is bound to it
await this.uow.withTransaction(tx => this.userRepository.withTx(tx).upsertPendingUser({...}));
```

Repositories never call `$transaction` themselves; the `UNIT_OF_WORK_PORT` adapter owns the transaction (with timeout and retry).

## Repository Naming

| Type    | Pattern                            | Example                 |
| ------- | ---------------------------------- | ----------------------- |
| Port    | `<entity>.repository.port.ts`      | `UserRepositoryPort`    |
| Adapter | `<entity>.repository.adapter.ts`   | `UserRepositoryAdapter` |
| Mapper  | `<entity>.prisma.mapper.ts`        | `UserPrismaMapper`      |

## Best Practices

1. **Return entities** - Every read goes through `UserPrismaMapper.toDomain`.
2. **Soft delete by default** - `deletedAt: null` in every read/update `where`.
3. **Specific write methods** - `updatePassword`, `updateVerificationStatus` instead of exposing raw Prisma `update` data.
4. **No business logic** - No rules, no hashing, no errors other than translating infra failures.
5. **Transactions via UoW** - `withTx(tx)`, never `$transaction` inside the adapter.
6. **Pagination** - List methods take `{page, limit}` and return `{data, total}` (skill `nestjs-pagination`).

## Do's and Don'ts

| Do                              | Don't                                       |
| ------------------------------- | ------------------------------------------- |
| ✅ Implement the domain port    | ❌ Inject the adapter into use cases        |
| ✅ Return domain entities       | ❌ Return Prisma rows                       |
| ✅ Filter soft-deleted rows     | ❌ Forget `deletedAt: null`                 |
| ✅ `withTx(tx)` for transactions | ❌ `$transaction` inside the repository     |
| ✅ Keep Prisma in infrastructure | ❌ Prisma calls in use cases (`tx.user.*`) |

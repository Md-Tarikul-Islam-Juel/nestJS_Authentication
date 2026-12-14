---
name: repository
description: Repository patterns - port interfaces and Prisma implementation for NestJS Clean Architecture
---

# Repository Pattern

Repository pattern - data access abstraction with ports and adapters.

## Flow

```
Service / UseCase → Repository Port → Repository Implementation → Database
```

## Repository Port (Interface)

```typescript
// domain/repositories/user.repository.port.ts
export interface UserRepositoryPort {
  // Create
  create(user: User): Promise<User>;

  // Read
  findById(id: bigint): Promise<User | null>;
  findByEmail(email: string): Promise<User | null>;
  findByCondition(where: Prisma.UserWhereInput): Promise<User[]>;

  // Pagination
  findPaginated(params: FindPaginatedParams): Promise<{ data: User[]; total: number }>;

  // Update
  update(id: bigint, data: Partial<User>): Promise<User>;

  // Delete
  delete(id: bigint): Promise<void>;

  // Count
  count(where: Prisma.UserWhereInput): Promise<number>;
}
```

## Repository Implementation

```typescript
// infrastructure/repositories/user.prisma.repository.ts
@Injectable()
export class UserPrismaRepository implements UserRepositoryPort {
  constructor(private readonly prisma: PrismaService) {}

  async create(user: User): Promise<User> {
    const data = UserMapper.toPrisma(user);
    const entity = await this.prisma.user.create({ data });
    return UserMapper.toDomain(entity);
  }

  async findById(id: bigint): Promise<User | null> {
    const entity = await this.prisma.user.findUnique({ where: { id } });
    return entity ? UserMapper.toDomain(entity) : null;
  }

  async findByEmail(email: string): Promise<User | null> {
    const entity = await this.prisma.user.findUnique({
      where: { email: email.toLowerCase() },
    });
    return entity ? UserMapper.toDomain(entity) : null;
  }

  async findPaginated(params: FindPaginatedParams): Promise<{ data: User[]; total: number }> {
    const { page, limit, where, orderBy } = params;
    const skip = (page - 1) * limit;

    const [data, total] = await Promise.all([
      this.prisma.user.findMany({
        where,
        skip,
        take: limit,
        orderBy,
      }),
      this.prisma.user.count({ where }),
    ]);

    return {
      data: data.map(UserMapper.toDomain),
      total,
    };
  }

  async update(id: bigint, data: Partial<User>): Promise<User> {
    const entity = await this.prisma.user.update({
      where: { id },
      data: UserMapper.toPrismaUpdate(data),
    });
    return UserMapper.toDomain(entity);
  }

  async delete(id: bigint): Promise<void> {
    await this.prisma.user.delete({ where: { id } });
  }

  async count(where: Prisma.UserWhereInput): Promise<number> {
    return this.prisma.user.count({ where });
  }
}
```

## Repository Naming

| Type           | Pattern                           | Example                |
| -------------- | --------------------------------- | ---------------------- |
| Port           | `<Resource>.repository.port.ts`   | `UserRepositoryPort`   |
| Implementation | `<Resource>.prisma.repository.ts` | `UserPrismaRepository` |
| Mapper         | `<Resource>.mapper.ts`            | `UserMapper`           |

## Best Practices

1. **CRUD Operations** - Create, Read, Update, Delete
2. **Query Building** - Complex where clauses
3. **Pagination** - Skip/take
4. **Transactions** - Unit of Work integration
5. **No Business Logic** - Pure data access
6. **Port/Adapter** - Use interfaces in domain, implementations in infrastructure
7. **Mappers** - Convert between entity and database models
8. **Transactions** - Use `$transaction` for atomic operations

## Do's and Don'ts

| Do                           | Don't                                        |
| ---------------------------- | -------------------------------------------- |
| ✅ Use ports (interfaces)    | ❌ Inject concrete implementations           |
| ✅ Return entities to domain | ❌ Return raw database objects               |
| ✅ Use mappers               | ❌ Mix data formats                          |
| ✅ Handle transactions       | ❌ Make multiple queries without transaction |
| ✅ Use pagination            | ❌ Return unlimited data                     |
| ✅ Validate before save      | ❌ Skip validation                           |
| ✅ Use async/await           | ❌ Use callbacks                             |

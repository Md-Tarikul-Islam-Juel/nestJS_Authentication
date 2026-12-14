---
name: pagination_implementation
description: NestJS backend implementation guide for offset and cursor pagination
---

# Pagination — Backend Implementation Guide (NestJS)

> Part of the pagination skill. See also: [PAGINATION.md](./PAGINATION.md) for API contract and design principles.

---

## Table of contents

1. [Shared layer (mandatory)](#1-shared-layer-mandatory)
2. [DTO — query validation](#2-dto--query-validation)
3. [Controller pattern](#3-controller-pattern)
4. [Service layer](#4-service-layer)
5. [Repository (Prisma)](#5-repository-prisma)
6. [Adding pagination to a new endpoint](#6-adding-pagination-to-a-new-endpoint)

---

## 1. Shared layer (mandatory)

All pagination logic **must** use the shared helper. No ad-hoc offset math in controllers or repositories.

**Location:** `src/common/pagination`

### Exported types

| Type | Purpose |
|------|---------|
| `PaginationParams` | Raw input: `{ page?, limit? }` |
| `NormalizedPaginationParams` | Safe output: `{ page, limit, offset }` |
| `PaginationMeta` | Offset response meta shape |
| `CursorPaginationMeta` | Cursor response meta shape |
| `PaginatedResponse<T>` | `{ data: T[], pagination: PaginationMeta }` |
| `CursorPaginatedResponse<T>` | `{ data: T[], pagination: CursorPaginationMeta }` |
| `PaginationConfig` | Per-endpoint config overrides |

### `PaginationHelper` methods

| Method | Purpose |
|--------|---------|
| `normalizeParams(params, config)` | Returns safe `page`, `limit`, `offset` — applies defaults and clamps to min/max. |
| `normalizeLimit(limit, config)` | Returns a safe `limit` for cursor endpoints — default + clamp to `maxLimit`. |
| `calculateOffset(page, limit)` | `(page - 1) * limit` |
| `calculateTotalPages(total, limit)` | `ceil(total / limit)` |
| `hasNextPage(total, page, limit)` | `page * limit < total` |
| `createMeta(page, limit, total)` | Builds `PaginationMeta` object. |
| `buildResponse(data, total, params, config)` | Full `{ data, pagination }` offset response. |
| `createCursorMeta(nextCursor, limit, hasNextPage)` | Builds `CursorPaginationMeta` (`{ nextCursor, limit, hasNextPage }`). |
| `buildCursorResponse(data, nextCursor, limit, hasNextPage)` | Full `{ data, pagination }` cursor response. |

**Config defaults:** `defaultPage=1`, `defaultLimit=20`, `minLimit=1`, `maxLimit=100`.  
Override per endpoint via `PaginationConfig`.

---

## 2. DTO — query validation

Use the shared DTO so `page` and `limit` are type-checked (query strings arrive as strings, so `transform: true` + `@Type(() => Number)` are required). It validates **types only**; defaults and the max clamp are applied by `PaginationHelper.normalizeParams`.

**Location:** `src/common/pagination/dto/pagination.dto.ts`

```ts
import { Type } from 'class-transformer';
import { IsInt, IsOptional, IsString, MaxLength, Min } from 'class-validator';

export class PaginationDto {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  page?: number;          // default applied by normalizeParams (1)

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  limit?: number;         // default 20, clamped to maxLimit by normalizeParams
}

export class CursorPaginationDto {
  @IsOptional()
  @IsString()
  @MaxLength(200)
  cursor?: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  limit?: number;
}
```

Endpoint query DTOs extend these and add `q`, `sort` and `filter` with allowlists:

```ts
// interface/dto/request/list-customers.query.dto.ts
const SORTABLE = ['createdAt', 'name', 'id'] as const;

export class ListCustomersQueryDto extends PaginationDto {
  @IsOptional() @IsString() @MaxLength(100)
  q?: string;

  @IsOptional()
  @Matches(new RegExp(`^(${SORTABLE.join('|')}):(asc|desc)(,(${SORTABLE.join('|')}):(asc|desc))*$`))
  sort?: string;                                   // e.g. createdAt:desc

  @IsOptional() @ValidateNested() @Type(() => CustomerFilterDto)
  filter?: CustomerFilterDto;                      // ?filter[status]=ACTIVE
}

export class CustomerFilterDto {
  @IsOptional() @IsEnum(CustomerStatus)
  status?: CustomerStatus;
}
```

> **Prerequisite:** Global `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true })` — unknown query params (including unknown `filter[...]` keys) are rejected with 400.

---

## 3. Controller pattern

### Offset-based

**Steps:**

1. Accept `@Query() query: ListXQueryDto`.
2. Define the endpoint's `PaginationConfig` (`defaultLimit`, `maxLimit`) as a constant.
3. Call `PaginationHelper.normalizeParams(query, config)`.
4. Build a Query object and call the service.
5. Service returns `{ data, total }` (entities).
6. Map entities with the mapper and build meta with `PaginationHelper.createMeta(...)`.

```ts
const CUSTOMERS_PAGINATION: PaginationConfig = { defaultLimit: 20, maxLimit: 100 };

@Get(':shopId/customers')
@HttpCode(HttpStatus.OK)
async listCustomers(
  @Param('shopId', ParseSnowflakeIdPipe) shopId: bigint,
  @Query() query: ListCustomersQueryDto,
): Promise<PaginatedResponse<CustomerResponseDto>> {
  const params = PaginationHelper.normalizeParams(query, CUSTOMERS_PAGINATION);
  const { data, total } = await this.customersService.list(
    ListCustomersQuery.fromInput({ shopId, q: query.q, sort: query.sort, filter: query.filter }, params),
  );

  return {
    data: CustomerMapper.toResponseList(data),
    pagination: PaginationHelper.createMeta(params.page, params.limit, total),
  };
}
```

### Cursor-based

```ts
const ACTIVITY_PAGINATION: PaginationConfig = { defaultLimit: 20, maxLimit: 100 };

@Get()
@HttpCode(HttpStatus.OK)
async listActivities(@Query() query: CursorPaginationDto): Promise<CursorPaginatedResponse<ActivityResponseDto>> {
  const limit = PaginationHelper.normalizeLimit(query.limit, ACTIVITY_PAGINATION);   // number, clamped
  const { data, nextCursor, hasNextPage } = await this.activitiesService.list(
    ListActivitiesQuery.fromInput({ cursor: query.cursor, limit }),
  );

  return {
    data: ActivityMapper.toResponseList(data),
    pagination: PaginationHelper.createCursorMeta(nextCursor ?? null, limit, hasNextPage),
  };
}
```

---

## 4. Service layer

- **Input:** a Query object carrying `NormalizedPaginationParams` (`page`, `limit`, `offset`) — or `{ cursor?, limit }` for cursor.
- **Output:** `{ data: Entity[], total: number }` for offset — or `{ data: Entity[], nextCursor?: string, hasNextPage: boolean }` for cursor.
- The service is a thin facade: it calls the use case; the use case calls the repository port.

```ts
async list(query: ListCustomersQuery): Promise<{ data: Customer[]; total: number }> {
  return this.listCustomersUseCase.execute(query);
}
```

> **Rule:** Services orchestrate use cases. Use cases own the query logic and call repository ports. Never inject a repository token into a service.

---

## 5. Repository (Prisma)

### Offset example

```ts
// infrastructure/prisma/customer.repository.adapter.ts
async findPaginated(
  filter: CustomerListFilter,                        // domain type: { shopId, q?, status?, sort }
  { limit, offset }: NormalizedPaginationParams,
): Promise<{ data: Customer[]; total: number }> {
  const where: Prisma.CustomerWhereInput = {
    shopId: filter.shopId,
    deletedAt: null,                                   // soft delete
    ...(filter.status && { status: filter.status }),
    ...(filter.q && { name: { contains: filter.q, mode: 'insensitive' } }),
  };

  const [total, rows] = await Promise.all([
    this.db.customer.count({ where }),
    this.db.customer.findMany({
      where,
      skip: offset,
      take: limit,
      orderBy: [...filter.sort.map(({ field, dir }) => ({ [field]: dir })), { id: 'desc' }],   // id = tie-breaker
    }),
  ]);

  return { data: rows.map(CustomerPrismaMapper.toDomain), total };
}
```

**Rules:**
- Use the **same `where`** for both `findMany` and `count`.
- Always end `orderBy` with `id` as a unique tie-breaker so pages are stable.
- Use `offset` from `NormalizedPaginationParams` directly — do not recalculate `skip`.
- Filter soft-deleted rows (`deletedAt: null`).

### Cursor example

```ts
async findCursorPaginated(params: { cursor?: string; limit: number }): Promise<{ data: ActivityLog[]; nextCursor?: string; hasNextPage: boolean }> {
  const { cursor, limit } = params;                    // limit is a validated, clamped number
  const cursorId = cursor ? decodeCursor(cursor) : undefined;   // throws InvalidCursorError (400) if malformed

  const rows = await this.db.activityLog.findMany({
    where: { deletedAt: null },
    take: limit + 1,                                   // fetch one extra to detect next page
    ...(cursorId !== undefined ? { cursor: { id: cursorId }, skip: 1 } : {}),
    orderBy: { id: 'desc' },
  });

  const hasNextPage = rows.length > limit;
  const data = hasNextPage ? rows.slice(0, limit) : rows;
  const nextCursor = hasNextPage ? encodeCursor(data[data.length - 1].id) : undefined;

  return { data: data.map(ActivityLogPrismaMapper.toDomain), nextCursor, hasNextPage };
}
```

**Cursor helpers** (`src/common/pagination/cursor.ts`):

```ts
export function encodeCursor(id: bigint): string {
  return Buffer.from(JSON.stringify({ id: id.toString() })).toString('base64url');
}

export function decodeCursor(cursor: string): bigint {
  try {
    const { id } = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8')) as { id?: unknown };
    if (typeof id !== 'string' || !/^\d{1,19}$/.test(id)) throw new Error('bad id');
    return BigInt(id);
  } catch {
    throw new InvalidCursorError();                    // DomainError, 400, INVALID_CURSOR
  }
}
```

- Use `base64url` (URL-safe, no `+` `/` `=`).
- Always fetch `limit + 1` rows; slice to `limit`; `nextCursor` only when `hasNextPage`.

---

## 6. Adding pagination to a new endpoint

Follow this checklist every time:

- [ ] **DTO** — extend `PaginationDto` / `CursorPaginationDto`; add `q`, allowlisted `sort`, typed `filter`.
- [ ] **Controller** — endpoint `PaginationConfig` constant; `PaginationHelper.normalizeParams`; map with the mapper; return `{ data, pagination }`.
- [ ] **Service** — thin facade to the use case.
- [ ] **Repository** — same `where` for `findMany` + `count`; soft-delete filter; `id` tie-breaker; `limit + 1` for cursor.
- [ ] **Docs** — document query params and response in Swagger.

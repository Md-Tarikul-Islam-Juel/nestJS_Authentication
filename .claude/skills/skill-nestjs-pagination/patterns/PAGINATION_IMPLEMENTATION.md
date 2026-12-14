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
| `calculateOffset(page, limit)` | `(page - 1) * limit` |
| `calculateTotalPages(total, limit)` | `ceil(total / limit)` |
| `hasNextPage(total, page, limit)` | `page * limit < total` |
| `createMeta(page, limit, total)` | Builds `PaginationMeta` object. |
| `buildResponse(data, total, params, config)` | Full `{ data, pagination }` offset response. |
| `createCursorMeta(cursor, limit, hasNextPage)` | Builds `CursorPaginationMeta` object. |
| `buildCursorResponse(data, pagination, limit)` | Full `{ data, pagination }` cursor response. |

**Config defaults:** `defaultPage=1`, `defaultLimit=20`, `minLimit=1`, `maxLimit=100`.  
Override per endpoint via `PaginationConfig`.

---

## 2. DTO — query validation

Use the shared DTO so `page` and `limit` are validated and transformed (query strings arrive as strings — transform: true is required).

**Location:** `src/common/pagination/dto/pagination.dto.ts`

```ts
import { IsInt, IsOptional, Min } from 'class-validator';
import { Type } from 'class-transformer';

export class PaginationDto {
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  page?: number = 1;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  limit?: number = 10;
}
```

> **Prerequisite:** Global `ValidationPipe` must have `transform: true` so query params are coerced to numbers automatically.

---

## 3. Controller pattern

### Offset-based

**Steps:**

1. Accept `@Query() paginationDto: PaginationDto`.
2. Define `PaginationConfig` (`defaultLimit`, `maxLimit`).
3. Call `PaginationHelper.normalizeParams(paginationDto, config)`.
4. Pass normalized params to the service.
5. Service returns `{ data, total }`.
6. Create meta with `PaginationHelper.createMeta(...)`.
7. Return `buildPaginatedResponse(data, pagination)`.

```ts
import { PaginationHelper, PaginationConfig } from '../../../common/pagination';
import { PaginationDto } from '../../../common/pagination/dto/pagination.dto';
import { buildPaginatedResponse } from '../../../common/response/response.helper';

@Get('shop/:shopId')
async getCustomersByShopId(
  @Param('shopId', ParseIntPipe) shopId: number,
  @Query() paginationDto: PaginationDto,
) {
  const config: PaginationConfig = { defaultLimit: 10, maxLimit: 100 };
  const params = PaginationHelper.normalizeParams(paginationDto, config);

  const { data, total } = await this.customerService.getCustomersByShopIdPaginated(
    shopId,
    params,
  );

  const pagination = PaginationHelper.createMeta(params.page, params.limit, total);
  return buildPaginatedResponse(data, pagination);
}
```

### Cursor-based

```ts
@Get('feed')
async getFeed(@Query('cursor') cursor?: string, @Query('limit') limit = 20) {
  const { data, nextCursor, hasNextPage } = await this.feedService.getFeed({ cursor, limit });

  const pagination = PaginationHelper.createCursorMeta(nextCursor, limit, hasNextPage);
  return buildPaginatedResponse(data, pagination); // Ensure buildPaginatedResponse supports cursor meta
}
```

---

## 4. Service layer

- **Input:** `NormalizedPaginationParams` (`page`, `limit`, `offset`) for offset — or `{ cursor?, limit }` for cursor.
- **Output:** `{ data: T[], total: number }` for offset — or `{ data: T[], nextCursor?: string, hasNextPage: boolean }` for cursor.
- Keep business logic here; **do not call repositories directly** — delegate to a use case.

```ts
// Offset
async getCustomersByShopIdPaginated(
  shopId: number,
  params: NormalizedPaginationParams,
): Promise<{ data: Customer[]; total: number }> {
  return this.getCustomersByShopIdUseCase.execute(shopId, params);
}

// Cursor
async getFeed(
  params: { cursor?: string; limit: number },
): Promise<{ data: FeedItem[]; nextCursor?: string; hasNextPage: boolean }> {
  return this.getFeedUseCase.execute(params);
}
```

> **Rule:** Services orchestrate use cases. Use cases own the query logic and call repositories. Never import a repository token directly into a service.

---

## 5. Repository (Prisma)

### Offset example

```ts
async findPaginated(
  shopId: number,
  { page, limit, offset }: NormalizedPaginationParams,
): Promise<{ data: Customer[]; total: number }> {
  const where = { shopId, isDeleted: false };

  const [total, rows] = await Promise.all([
    this.prisma.customer.count({ where }),
    this.prisma.customer.findMany({
      where,
      skip: offset,
      take: limit,
      orderBy: { id: 'desc' },
    }),
  ]);

  return { data: rows.map(r => this.mapToDomain(r)), total };
}
```

**Rules:**
- Use the **same `where`** for both `findMany` and `count`.
- Always `orderBy: { id: 'desc' }` — prefer `id` over `createdAt` for stable, index-efficient pagination.
- Use `offset` from `NormalizedPaginationParams` directly — do not recalculate `skip` in the repository.

### Cursor example

```ts
async findCursorPaginated(params: {
  cursor?: string;
  limit: number;
}): Promise<{ data: ActivityLog[]; nextCursor?: string; hasNextPage: boolean }> {
  const { cursor, limit } = params;

  // Decode cursor → last seen id
  const cursorId = cursor
    ? BigInt(JSON.parse(Buffer.from(cursor, 'base64').toString()).id)
    : undefined;

  const rows = await this.prisma.activityLog.findMany({
    take: limit + 1,                          // fetch one extra to detect next page
    ...(cursorId ? { cursor: { id: cursorId }, skip: 1 } : {}),
    orderBy: { id: 'desc' },
  });

  const hasNextPage = rows.length > limit;
  const data = hasNextPage ? rows.slice(0, limit) : rows;

  // Encode next cursor from last item's id
  const lastItem = data[data.length - 1];
  const nextCursor = lastItem
    ? Buffer.from(JSON.stringify({ id: lastItem.id.toString() })).toString('base64')
    : undefined;

  return { data: data.map(r => this.mapToDomain(r)), nextCursor, hasNextPage };
}
```

**Cursor encoding rules:**
- Encode: `Buffer.from(JSON.stringify({ id: item.id.toString() })).toString('base64')`
- Decode: `JSON.parse(Buffer.from(cursor, 'base64').toString())`
- Always fetch `limit + 1` rows; slice to `limit` and set `hasNextPage = rows.length > limit`.

---

## 6. Adding pagination to a new endpoint

Follow this checklist every time:

- [ ] **DTO** — add `PaginationDto` to `@Query()` (or extend it for module-specific params like `search`).
- [ ] **Controller** — define `PaginationConfig`; call `PaginationHelper.normalizeParams`; return `buildPaginatedResponse(data, pagination)`.
- [ ] **Service** — accept normalized params; return `{ data, total }` or `{ data, nextCursor, hasNextPage }`.
- [ ] **Repository** — same `where` for `findMany` + `count`; use `offset` / `take`; order by deterministic column.
- [ ] **Test** — cover: first page, last page, empty result, out-of-range page, limit clamping.
- [ ] **Docs** — document in Swagger and API reference.

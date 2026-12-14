---
name: nestjs-pagination
description: Offset/cursor pagination - strategy, params, response shape, PaginationHelper/PaginationDto usage, repository queries. Use for any list endpoint.
---

# Pagination

> **If the files/utilities named here don't exist in the current repo:** treat this skill as the spec — create them exactly as described (same paths, names, signatures) instead of inventing alternatives; never import a path you haven't verified exists.
> Code samples use placeholder names (`order`, `activity`, `filters`) — replace with the real module's names; verify every import path exists.

## Choose
Offset (default): CRUD/admin lists, totals, arbitrary filters, < ~100k rows/tenant. Cursor: feeds, infinite scroll, huge/append-only tables, no total.

## Contract
- Query: `?page=1&limit=20` (+ `sort/filter/q` → nestjs-rest-api) · cursor: `?cursor=<opaque>&limit=20`.
- Final body (after `ApiResponseInterceptor`): `{status, message, data: [...], pagination: {page, limit, total, totalPages, hasNextPage, hasPreviousPage}, meta}`; cursor: `pagination: {cursor, limit, hasNextPage}`.
- Bad params are clamped, not rejected: page<1/NaN→1, limit<1→1, >max→max, missing→defaults. Out-of-range or empty → 200 `data: []`, never 404. Total only in `pagination.total`.

## Use the shared layer (`src/common/pagination`)
- `PaginationDto` (`page?`, `limit?`, `@Type(() => Number) @IsInt() @Min(1)`), extend for filters.
- `PaginationHelper.normalizeParams(q, config)` → `{page, limit, offset}`; `buildResponseWithPagination(data, total, params, config)` → `{data, pagination}`. Do **not** use `buildResponse`/`buildCursorResponse` (legacy `meta` key); for cursor return `{data, pagination: createCursorMeta(cursor, limit, hasNext)}`.
- `DEFAULT_PAGINATION_CONFIG`: page 1, limit 20, min 1, max 100.

## Repository
```ts
// offset — same where for count and page, stable order
const where = {organizationId, deletedAt: null, ...filters};
const [total, rows] = await this.db.$transaction([
  this.db.order.count({where}),
  this.db.order.findMany({where, skip: offset, take: limit, orderBy: [{createdAt: 'desc'}, {id: 'desc'}]}),
]);
// cursor — limit + 1, id tie-breaker, base64url cursor
const after = cursor ? JSON.parse(Buffer.from(cursor, 'base64url').toString()) : undefined;
const rows = await this.db.activity.findMany({where, take: limit + 1, orderBy: {id: 'desc'},
  ...(after && {cursor: {id: BigInt(after.id)}, skip: 1})});
const hasNextPage = rows.length > limit, data = rows.slice(0, limit);
const nextCursor = hasNextPage ? Buffer.from(JSON.stringify({id: data.at(-1)!.id.toString()})).toString('base64url') : null;
```
Invalid cursor → 400. Index `where` + `orderBy` columns. Cap offset depth (e.g. page ≤ 500) or switch to cursor.

## Checklist
DTO extends `PaginationDto` · config with `maxLimit` · helper used · same `where` for count/page · id tie-breaker · Swagger query + response · tests: first, last, empty, out-of-range, clamped.

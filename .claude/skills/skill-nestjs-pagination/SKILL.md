---
name: nestjs-pagination
description: Offset and cursor pagination for list endpoints - strategy choice, query params, response schema, normalization/clamping, shared PaginationHelper + PaginationDto, controller/use case/Prisma repository patterns, cursor encoding. Use for any list endpoint.
---

# Pagination

## Strategy
- **Offset (default)**: CRUD lists, dashboards, "page X of Y", total needed, arbitrary filters/sort, < ~100k rows per tenant.
- **Cursor (when justified)**: feeds, infinite scroll, append-only or very large tables, no total needed, stable order.

## Contract
- Offset query: `?page=1&limit=20` (+ filters/sort per `nestjs-rest-api`: `?sort=createdAt:desc&filter[status]=ACTIVE&q=john`).
- Offset response (200):
```json
{"data":[…],"pagination":{"page":2,"limit":20,"total":156,"totalPages":8,"hasNextPage":true,"hasPreviousPage":true}}
```
- Cursor query `?cursor=<opaque>&limit=20` → `{"data":[…],"pagination":{"cursor":"<next|null>","limit":20,"hasNextPage":true}}`.
- Total only in `pagination.total` (no `X-Total-Count`). Empty or out-of-range page → 200 with `data: []` (never 404); `total=0` ⇒ `totalPages=0`, both flags false.
- Invalid params are **normalized, not rejected**: page<1/NaN → 1; limit<1 → 1; limit>max → max; missing → defaults. Echo the applied values.

## Shared layer (`src/common/pagination`) — never hand-roll offset math
- `PaginationDto` (`dto/pagination.dto.ts`): `page?`, `limit?` with `@IsOptional() @Type(() => Number) @IsInt() @Min(1)`; needs global `ValidationPipe({transform: true})`. Extend it for module params (`search`, filters).
- `PaginationHelper`: `normalizeParams(params, config) → {page, limit, offset}` · `createMeta(page, limit, total)` · `buildResponseWithPagination(data, total, params, config)` → `{data, pagination}` (**use this**; `buildResponse` returns legacy `{data, meta}`) · `createCursorMeta(cursor, limit, hasNext)`. `buildCursorResponse` also returns `{data, meta}` — wrap as `{data, pagination: createCursorMeta(...)}` to match the contract.
- `createPaginatedResponse(...)` one-liner: normalize → fetcher → response.
- `DEFAULT_PAGINATION_CONFIG`: `defaultPage 1, defaultLimit 20, minLimit 1, maxLimit 100`; override per endpoint.
- Types: `NormalizedPaginationParams`, `PaginationMeta`, `PaginatedResponse<T>`, `CursorPaginationMeta`, `CursorPaginatedResponse<T>`.

## Layers
- **Controller**: `@Query() q: ListXDto` → `PaginationHelper.normalizeParams(q, CONFIG)` → service → `PaginationHelper.buildResponseWithPagination(data, total, params, CONFIG)`.
- **Service → use case**: use case receives normalized params + filters, calls the repository port, returns `{data, total}` or `{data, nextCursor, hasNextPage}`.
- **Repository (offset)** — same `where` for count and page, deterministic order:
```ts
const where = {shopId, deletedAt: null, ...filters};
const [total, rows] = await this.db.$transaction([
  this.db.customer.count({where}),
  this.db.customer.findMany({where, skip: offset, take: limit, orderBy: [{createdAt: 'desc'}, {id: 'desc'}]}),
]);
return {data: rows.map(UserPrismaMapper.toDomain), total};
```
- **Repository (cursor)** — fetch `limit + 1`, keyset on the sort key + `id` tie-breaker, same filters:
```ts
const after = cursor ? JSON.parse(Buffer.from(cursor, 'base64url').toString()) : undefined; // {id: string}
const rows = await this.db.activity.findMany({
  where, take: limit + 1, orderBy: {id: 'desc'},
  ...(after && {cursor: {id: BigInt(after.id)}, skip: 1}),
});
const hasNextPage = rows.length > limit;
const data = rows.slice(0, limit);
const nextCursor = hasNextPage ? Buffer.from(JSON.stringify({id: data.at(-1)!.id.toString()})).toString('base64url') : null;
```
- Cursor = base64url JSON of the last item's sort keys; treat as opaque; invalid cursor → 400. Snowflake `id DESC` is a valid time order.

## Performance
Index the `where` + `orderBy` columns (composite, equality first). Cap offset depth (e.g. page ≤ 500) or switch to cursor. Avoid `count` on huge tables when not needed (cursor).

## Checklist
DTO extends `PaginationDto` · config with maxLimit · helper used · same where for count/page · stable order with id tie-breaker · Swagger documents query + response · tests: first/last/empty/out-of-range/clamped limit.

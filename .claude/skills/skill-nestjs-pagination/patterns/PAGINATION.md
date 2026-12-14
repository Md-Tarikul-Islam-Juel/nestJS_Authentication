---
name: pagination_guideline
description: Offset and cursor pagination, list endpoints, API pagination for NestJS
---

# Pagination — Developer Guide

---

## Table of contents

1. [Design principles](#1-design-principles)
2. [API contract](#2-api-contract)
3. [Backend implementation (NestJS)](#3-backend-implementation-nestjs)
4. [Validation and error handling](#4-validation-and-error-handling)

---

## 1. Design principles



### 1.1 Strategy: offset vs cursor

| Strategy | Type | Query params | Use when | Default for this platform |
|----------|------|--------------|----------|---------------------------|
| **Offset** | Page-based | `page`, `limit` | Dashboards, CRUD lists, “Page X of Y”, total count needed | **Yes** — use for all new list endpoints |
| **Cursor** | Keyset / Seek-based | `cursor`, `limit` | Infinite scroll, feeds, very large lists, total count not needed | Only when explicitly approved (e.g. activity logs) |


### 1.2 Strategy selection:

| Criterion | → Offset | → Cursor |
|-----------|----------|----------|
| **Data volume** | Moderate (< ~100 k rows per tenant) | Very large or unbounded tables |
| **UX pattern** | Numbered pages, "Go to page N", "Page X of Y" | Infinite scroll, "Load more", real-time feed |
| **Total count needed?** | Yes — show total items / total pages | No — `hasNextPage` only is sufficient |
| **Filter & sort flexibility** | Arbitrary multi-column filters and sort | Fixed or append-only ordering (e.g. `id DESC`) |
| **Data mutability** | Rows may be inserted, updated, or deleted | Append-only; rows are never re-ordered |
| **Deep pagination** | Acceptable up to a defined page cap | Required (no performance cliff at high offsets) |
| **Default choice** | ✅ **Yes — use for all new list endpoints** | Only when explicitly approved |

---

## 2. API contract

### 2.1 Query parameters (offset-based)

| Parameter | Type | Required | Default | Min | Max | Description |
|-----------|------|----------|---------|-----|-----|-------------|
| `page` | integer | No | `1` | 1 | — | 1-based page index. |
| `limit` | integer | No | Per-endpoint (e.g. `10` or `20`) | 1 | Per-endpoint (e.g. `100`) | Items per page. Server enforces max. |
| `q` | string | No | — | — | 100 chars | Optional full-text search; the endpoint documents which fields it searches. Case-insensitive. |
| `sort` | string | No | per endpoint | — | — | `field:dir[,field:dir]`, allowlisted fields only (e.g. `createdAt:desc`). |
| `filter[<field>]` | string | No | — | — | — | Exact-match filter on an allowlisted field (e.g. `filter[status]=ACTIVE`). |

**Example request:**

```http
GET /v1/shops/694455946444804097/customers?page=2&limit=20&q=john
```

### 2.2 Response schema (offset-based)

All offset-paginated list endpoints return this structure.

**Success (200 OK):**

```json
{
  "data": [
    { "id": "694455946444804101", "name": "Customer A", "shopId": "694455946444804097" },
    { "id": "694455946444804102", "name": "Customer B", "shopId": "694455946444804097" }
  ],
  "pagination": {
    "page": 2,
    "limit": 20,
    "total": 156,
    "totalPages": 8,
    "hasNextPage": true,
    "hasPreviousPage": true
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `data` | array | Items for the current page. May be empty. |
| `pagination.page` | integer | Current page (1-based). |
| `pagination.limit` | integer | Page size applied (after server normalization). |
| `pagination.total` | integer | Total number of items matching the request (with filters). ≥ 0. |
| `pagination.totalPages` | integer | `ceil(total / limit)`. ≥ 0. |
| `pagination.hasNextPage` | boolean | `true` when `page < totalPages`. |
| `pagination.hasPreviousPage` | boolean | `true` when `page > 1`. |

**Rules:**

- When `total === 0`: `data` is `[]`, `totalPages` is `0`, both booleans are `false`.
- When client requests a page beyond the last (e.g. `page=99` but only 8 pages): return same schema with `data: []` and `pagination` for that page (no 4xx).
- Total count is **only** in `pagination.total`. Do not use `X-Total-Count` or similar headers (keeps the contract in one place and needs no CORS `exposedHeaders`).

### 2.3 Response schema (cursor-based)

Used only when cursor-based pagination is approved.

**Query:** `GET /v1/activities?cursor=eyJpZCI6IjEwMCJ9&limit=20`

**Response (200):**

```json
{
  "data": [ ],
  "pagination": {
    "nextCursor": "eyJpZCI6IjEyMCJ9",
    "limit": 20,
    "hasNextPage": true
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `data` | array | Items for the current page. May be empty. |
| `pagination.nextCursor` | string \| null | A bookmark for the next page — internally a Base64-encoded pointer to the last item's ID (or sort key). Pass this value as `?cursor=` in your next request to get the next batch. If `null` or missing — you are on the last page. **Treat it as a black box: never decode or construct it manually.** |
| `pagination.limit` | integer | Page size applied (after server normalization). |
| `pagination.hasNextPage` | boolean | `true` when more records exist after this page. |

### 2.4 Combining with filters and sort

Pagination params are **additive** with existing query params — filters and sort apply to both strategies.

**Offset-based** (page + limit + filters + sort):

```http
GET /v1/shops/694455946444804097/customers?filter[status]=ACTIVE&sort=createdAt:desc&page=2&limit=20
```

| Param | Role |
|-------|------|
| `filter[status]=ACTIVE` | Filter |
| `sort=createdAt:desc` | Sort column + direction (server appends `id` as tie-breaker) |
| `page=2` | Which page |
| `limit=20` | Items per page |

**Cursor-based** (cursor + limit + filters — sort is fixed server-side):

```http
GET /v1/activities?filter[type]=LOGIN&cursor=eyJpZCI6IjEyMCJ9&limit=20
```

| Param | Role |
|-------|------|
| `filter[type]=LOGIN` | Filter |
| `cursor=eyJpZCI6IjEyMCJ9` | `nextCursor` from the previous response |
| `limit=20` | Items per page |

> **Rule:** Apply filters and sort **before** pagination — use the same `where` / `orderBy` for both the `findMany` and the `count` (offset) or the cursor seek (cursor).

---

## 3. Backend implementation (NestJS)

> Implementation details have been moved to the dedicated file:
> **[PAGINATION_IMPLEMENTATION.md](./PAGINATION_IMPLEMENTATION.md)**
>
> Covers: shared helper, DTO validation, controller pattern, service layer, Prisma repository (offset + cursor), and new endpoint checklist.



---



---

## 4. Validation and error handling

### 4.1 Validate, then clamp

Invalid **types** are client bugs and are rejected; values that are merely too large are clamped. This keeps the API strict (no silent surprises) while staying forgiving about page size.

| Input | Result | Why |
|-------|--------|-----|
| `page` missing | `page=1` | Default |
| `limit` missing | `limit=20` (or the endpoint's `defaultLimit`) | Default |
| `page=abc`, `page=0`, `page=-5` | **400** `VALIDATION_FAILED` | Not a positive integer (`PaginationDto`) |
| `limit=abc`, `limit=0` | **400** `VALIDATION_FAILED` | Not a positive integer |
| `limit=99999` | `limit=100` (endpoint `maxLimit`) | Clamped by `PaginationHelper.normalizeParams` |
| Unknown `sort` / `filter[...]` field | **400** `VALIDATION_FAILED` | Only allowlisted fields |
| Malformed `cursor` | **400** `INVALID_CURSOR` | Cursor could not be decoded |

> `PaginationDto` validates types; `PaginationHelper.normalizeParams` applies defaults and the max clamp. Never parse `page` / `limit` manually in controllers.

**Response:** the applied values are always reflected in `pagination` so the client knows what was used.

---

### 4.2 Empty and out-of-range pages

| Scenario | Behavior | HTTP Status |
|----------|----------|-------------|
| No records match filters | `data: []`, `total: 0`, `totalPages: 0`, both booleans `false` | **200** |
| `page` exceeds `totalPages` (e.g. `page=99`, only 8 pages exist) | `data: []`, `pagination` reflects the requested page as-is | **200** — never 404 |
| Dataset becomes empty after deletion | Same as "no records" above | **200** |

> **Rule:** Never return `404` for "page not found". An empty page is a valid, successful response.




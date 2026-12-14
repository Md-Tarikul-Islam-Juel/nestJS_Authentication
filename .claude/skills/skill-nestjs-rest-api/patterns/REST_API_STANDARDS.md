---
name: rest_api_standards
description: Comprehensive REST API design, HTTP methods, status codes, versioning, pagination, and structural guidelines for the NestJS backend.
---

# REST API Standards

This document outlines the strict RESTful API design guidelines for this NestJS backend. All new modules and endpoints must adhere to these standards to ensure consistency, predictability, and ease of use for frontend consumers.

---

## 🧱 1. Resources & URIs

URIs should represent resources (nouns) and not actions (verbs). Operations are defined by the HTTP method used.

| Design Rule | Explanation | ✅ Correct Pattern | ❌ Wrong Pattern |
|---|---|---|---|
| **Resource Nouns** | Use nouns to represent resources, not verbs. Actions are defined by HTTP methods (`GET`, `POST`). | `GET /users`<br>`GET /products` | `GET /getAllUsers`<br>`GET /get-products` |
| **Pluralization** | Always use plural nouns for collections to maintain consistency, even when fetching a single item by ID. | `GET /users`<br>`GET /users/123` | `GET /user`<br>`GET /user/123` |
| **Casing** | Use **kebab-case** strictly for all URI segments. Do not use camelCase, snake_case, or PascalCase. | `GET /customer-orders`<br>`GET /auth-tokens` | `GET /customerOrders`<br>`GET /auth_tokens` |
| **Nesting Limit** | Limit nesting to a maximum of **one** level of relationship to avoid deeply nested, hard-to-read URIs. | `GET /users/123/orders` | `GET /users/123/orders/456/items` |
| **State Transfers** | When a resource changes state (like login), model the "state" or "token" as the resource being created. | `POST /auth/sessions` (login)<br>`DELETE /auth/sessions` (logout) | `POST /login` |
| **RPC Exceptions** | If an action absolutely cannot be modeled as a CRUD resource, isolate the verb at the end of the URI. | `POST /orders/123/cancel`<br>`POST /auth/verify-otp` | `POST /cancel-order/123`<br>`POST /verifyOtp` |

---

## ⚙️ 2. HTTP Methods & Idempotency

Use standard HTTP methods to perform actions on resources.

| Method | Usage | Idempotent | Safe | Example |
|---|---|---|---|---|
| **GET** | Read/Retrieve resources. | Yes | Yes | `GET /products/123` |
| **POST** | Create a new resource or trigger an action. | No | No | `POST /orders` |
| **PUT** | Completely replace an existing resource. | Yes | No | `PUT /users/123` |
| **PATCH** | Partially update an existing resource. | No* | No | `PATCH /users/123` |
| **DELETE** | Remove a resource. | Yes | No | `DELETE /sessions/xyz` |

*\* PATCH can be made idempotent by design, but HTTP specs do not guarantee it.*

**Idempotency-Key Header:**
For critical POST operations (e.g., payments, order placements), require an `Idempotency-Key` header to safely retry requests without duplicating actions.

---

## 🧭 3. Versioning

APIs must be versioned to prevent breaking changes for existing consumers.

**Versioning Strategy:**
- **URI Versioning:** We strictly use URI versioning (e.g., `/v1/users`).
- **Granular Versioning:** 
  - **Global/Controller Level:** Apply `@Controller({ version: '1' })` to default all routes in a controller to `v1`.
  - **Endpoint Level:** Apply `@Version('2')` to a specific method (e.g., `findOneV2()`) to override the controller default, allowing a single route to be bumped without duplicating the entire controller.
- **Default Version:** Enable versioning in `main.ts` with `app.enableVersioning({ type: VersioningType.URI, defaultVersion: '1' })`. Use `VERSION_NEUTRAL` only for unversioned infrastructure routes (`/health`).

**Breaking vs. Additive Changes:**
Only introduce a new major version (e.g., `v2`) for **breaking changes**.

| Change Type | Requires New Version? | Examples |
|---|---|---|
| **Breaking** | 🚨 **Yes** | Removing a field, renaming a field, changing a data type (e.g., `string` to `number`), changing the structure of the JSON envelope, adding a *required* request payload field or query param. |
| **Additive** | ✅ **No** | Adding a new *optional* field to the response, adding a new endpoint, adding a new *optional* query parameter, adding new enum values (clients should ignore unknown enums). |

**Deprecation Policy:**
When bumping an endpoint from `v1` to `v2`:
1. Do not immediately delete the `v1` endpoint. 
2. Keep the `v1` endpoint active but mark it as deprecated in Swagger (`@ApiOperation({ deprecated: true })`).
3. Return standard HTTP headers in the `v1` response: `Deprecation: @<unix-seconds>` (RFC 9745) and `Sunset: <HTTP-date>` (RFC 8594), plus `Link: <https://docs/...>; rel="deprecation"`.

---

## 🔍 4. Query, Pagination, Filtering, Search

List endpoints must never return unbounded data. Standardize on the following query parameter conventions:

### Pagination

> **Implementation Guide**: For detailed backend instructions, refer to `skill-nestjs-pagination/patterns/PAGINATION_IMPLEMENTATION.md`.

- **Offset Pagination (Admin/Standard):** `?page=1&limit=20` (Default: `page=1`, `limit=20`, max `100`)
  - Best for admin dashboards and static tables.
- **Cursor Pagination (Feeds/High-Volume):** `?cursor={opaque}&limit=20` (Default: `limit=20`, max `100`)
  - Best for mobile app feeds, infinite scrolling, and highly concurrent data. The cursor is an opaque string returned by the previous page.
- **Total count** is returned in the body as `pagination.total` (offset only). Do **not** use an `X-Total-Count` header.

### Sorting
- Format: `?sort={field}:{direction}` — direction `asc` | `desc`
- Example: `?sort=createdAt:desc`
- Multi-sort: `?sort=priority:desc,createdAt:asc`
- Always append a unique tie-breaker (`id`) server-side so pages are stable.
- Only allowlisted fields are sortable; an unknown field → `400`.

### Filtering
- Use bracket notation for explicit filters.
- Example: `?filter[status]=ACTIVE&filter[businessId]=694455946444804097`
- Multiple values: `?filter[status]=ACTIVE,PENDING` (OR within one field, AND across fields).
- Only allowlisted fields are filterable; an unknown field → `400`.

### Searching
- **Full-Text:** `?q=search term` (one free-text parameter; the endpoint documents which fields it searches, max length 100)
- **Exact field matches** belong in `filter[...]`, not in search.


---

## 📡 5. Status Codes

Use appropriate semantic HTTP status codes.

### Success
- **200 OK**: Standard success (GET, PUT, PATCH, and POST actions that return a body).
- **201 Created**: Resource created (POST). Should include a `Location` header pointing to the new resource.
- **202 Accepted**: Async background task accepted.
- **204 No Content**: Successful DELETE (always) or any action with no body to return.

### Client Errors
- **400 Bad Request**: Validation failed, malformed payload, unknown sort/filter field.
- **401 Unauthorized**: Missing or invalid token/credentials.
- **403 Forbidden**: Authenticated, but lacks required role/permission.
- **404 Not Found**: Resource does not exist.
- **409 Conflict**: State conflict (e.g., email already exists, optimistic locking failure).
- **422 Unprocessable Entity**: Payload is syntactically valid but fails domain business rules.
- **429 Too Many Requests**: Rate limit exceeded.

### Server Errors
- **500 Internal Server Error**: Unhandled exception.
- **503 Service Unavailable**: Temporary outage or maintenance.

---

## ❗ 6. Error Handling (RFC 9457 / RFC 7807)

All error responses must follow the **RFC 9457 Problem Details** specification (it obsoletes RFC 7807 with the same shape), sent with `Content-Type: application/problem+json`. Details: `skill-nestjs-error-handling`.

**Standard Error Structure:**
```json
{
  "type": "https://api.example.com/problems/validation-failed",
  "title": "Bad Request",
  "status": 400,
  "detail": "Validation failed",
  "instance": "/v1/users",
  "code": "VALIDATION_FAILED",
  "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
  "errors": [
    {
      "field": "email",
      "message": "email must be a valid email address"
    }
  ]
}
```


---

## ✅ 7. Success Responses

- **Single resource:** return the resource DTO itself (no wrapper): `{ "id": "694455946444804097", "email": "..." }`.
- **Lists:** `{ "data": [...], "pagination": { ... } }` — see `skill-nestjs-pagination`.
- **201 Created:** body = the created resource + `Location: /v1/users/{id}` header.
- **204 No Content:** no body (DELETE).
- **JSON conventions:** `camelCase` keys, ISO-8601 UTC timestamps (`2026-01-01T00:00:00.000Z`), Snowflake ids as decimal **strings**, money as integer minor units.
- **Never leak:** password hashes, internal flags, Prisma rows, stack traces.

## 🔐 8. Endpoint Checklist

- [ ] Plural kebab-case noun URI, max one nesting level
- [ ] Correct method and explicit status code (`201` create, `204` delete)
- [ ] DTO validated; every string has `@MaxLength`
- [ ] Guard + permission check; tenant/owner filter in the use case
- [ ] `@Throttle()` on public or sensitive routes
- [ ] Paginated if it returns a list; sort/filter fields allowlisted
- [ ] Swagger documents the success type and every error status
- [ ] Errors are RFC 9457 Problem Details

---
name: rest_api_standards
description: Comprehensive REST API design, HTTP methods, status codes, versioning, pagination, and structural guidelines for the NestJS backend.
---

# REST API Standards

This document outlines the strict RESTful API design guidelines for the Clemon ExploreBD backend. All new modules and endpoints must adhere to these standards to ensure consistency, predictability, and ease of use for frontend consumers.

---

## 🧱 1. Resources & URIs

URIs should represent resources (nouns) and not actions (verbs). Operations are defined by the HTTP method used.

| Design Rule | Explanation | ✅ Correct Pattern | ❌ Wrong Pattern |
|---|---|---|---|
| **Resource Nouns** | Use nouns to represent resources, not verbs. Actions are defined by HTTP methods (`GET`, `POST`). | `GET /users`<br>`GET /products` | `GET /getAllUsers`<br>`GET /get-products` |
| **Pluralization** | Always use plural nouns for collections to maintain consistency, even when fetching a single item by ID. | `GET /users`<br>`GET /users/123` | `GET /user`<br>`GET /user/123` |
| **Casing** | Use **kebab-case** strictly for all URI segments. Do not use camelCase, snake_case, or PascalCase. | `GET /customer-orders`<br>`GET /auth-tokens` | `GET /customerOrders`<br>`GET /auth_tokens` |
| **Nesting Limit** | Limit nesting to a maximum of **one** level of relationship to avoid deeply nested, hard-to-read URIs. | `GET /users/123/orders` | `GET /users/123/orders/456/items` |
| **State Transfers** | When a resource changes state (like login), model the "state" or "token" as the resource being created. | `POST /sessions` | `POST /login` |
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
- **URI Versioning:** We strictly use URI versioning (e.g., `/api/v1/users`).
- **Granular Versioning:** 
  - **Global/Controller Level:** Apply `@Controller({ version: '1' })` to default all routes in a controller to `v1`.
  - **Endpoint Level:** Apply `@Version('2')` to a specific method (e.g., `findOneV2()`) to override the controller default, allowing a single route to be bumped without duplicating the entire controller.
- **Default Version:** Ensure global versioning is enabled in `main.ts` with a default version of `1` or `VERSION_NEUTRAL`.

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
3. Return standard HTTP headers (`Deprecation: true` and `Sunset: {Date}`) in the `v1` response to warn consumers.

---

## 🔍 4. Query, Filtering, Search


### Sorting
- Format: `?sort={field}:{direction}`
- Example: `?sort=createdAt:desc`
- Multi-sort: `?sort=priority:desc,createdAt:asc`

### Filtering
- Use bracket notation for explicit filters.
- Example: `?filter[status]=ACTIVE&filter[businessId]=123`

### Searching
- **Full-Text:** `?q=search term`
- **Fielded Search:** `?search[name]=john&search[email]=@gmail.com`




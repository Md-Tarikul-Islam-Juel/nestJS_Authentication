---
name: nestjs-rest-api
description: REST endpoint design for this NestJS backend - URIs, methods, status codes, versioning/deprecation, sorting/filtering/search, idempotency, response and error format, Swagger docs. Use when designing, implementing or reviewing an endpoint.
---

# REST API Standards

## URIs
- Plural kebab-case nouns: `GET /users`, `GET /users/123`, `/customer-orders`. No verbs (`/getUsers` ✗).
- Max one nesting level: `/users/123/orders` ✓, `/users/1/orders/2/items` ✗ → `/order-items?filter[orderId]=2`.
- State transfer as a resource: `POST /sessions` over `POST /login`.
- Unavoidable actions: verb last, on the resource: `POST /orders/123/cancel`, `POST /auth/verify-otp`.

## Methods & status codes
| Method | Use | Idempotent | Success |
|---|---|---|---|
| GET | read | yes | 200 |
| POST | create / action | no | 201 (+`Location`) create, 200/202 action |
| PUT | full replace | yes | 200 |
| PATCH | partial update | no* | 200 |
| DELETE | remove | yes | 204 (no body) |

Errors: 400 malformed · 401 unauthenticated · 403 forbidden · 404 not found · 409 conflict/duplicate · 422 validation/business rule · 429 rate limited (+`Retry-After`) · 500 unexpected · 503 dependency down. Never 200 with an error body.

## Idempotency
Critical POSTs (payments, orders) require `Idempotency-Key` header; store key+response hash, replay the stored response on retry, 409 if same key with different payload.

## Versioning
- URI versioning, global in `main.ts` (`enableVersioning({type: VersioningType.URI, defaultVersion: '1'})`).
- Controller default `@Controller({path: 'users', version: '1'})`; bump one route with `@Version('2')` on a new method.
- New major only for breaking changes: removing/renaming fields, type changes, envelope changes, new required input. Additive (optional fields, new endpoints/params/enum values) = no bump.
- Deprecation: keep v1, `deprecated: true` in Swagger, send `Deprecation: true` + `Sunset: <date>` headers.

## Query conventions
- Sort `?sort=createdAt:desc,priority:asc` · Filter `?filter[status]=ACTIVE&filter[businessId]=123` · Full-text `?q=term` · Fielded `?search[name]=john`.
- Whitelist sortable/filterable fields in the DTO; reject unknown ones with 400.
- Pagination: see `nestjs-pagination` (cursor for feeds/large tables, offset for admin grids).

## Request / response
- Validate every body/query/param with class-validator DTOs; global `ValidationPipe({whitelist: true, forbidNonWhitelisted: true, transform: true})`.
- JSON camelCase; dates ISO-8601 UTC strings; money as integer minor units or decimal string; BigInt IDs serialized as strings.
- Return response DTO shapes (never Prisma models, never secrets/hashes). Where `ApiResponseInterceptor` (`common/response`) is registered, controllers return the plain DTO and it wraps `{status: 'success', message, data, meta}`; lists use `buildPaginatedResponse`. Never double-wrap.
- Errors: RFC 7807 Problem Details (`type, title, status, detail, instance, code, errors[]`) from the global filter — see `nestjs-error-handling`.

## Swagger
- Docs live in `interface/swagger/<x>.swagger.ts` as `ApiDocOptions`; controller uses `@ApiDoc(xSwagger.method)` + `@ApiTags`, `@ApiBearerAuth()` on protected routes.
- Document every success type and every error status the route can return.

## Checklist per endpoint
noun URI · right method/status · DTO validated · auth guard + permission · rate limit if public/sensitive · Swagger complete · paginated if list · no internal fields leaked.

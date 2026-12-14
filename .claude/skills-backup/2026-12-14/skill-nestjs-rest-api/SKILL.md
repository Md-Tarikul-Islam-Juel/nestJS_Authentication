---
name: nestjs-rest-api
description: REST endpoint design - URIs, methods, status codes, versioning, query syntax, idempotency, response envelope, Swagger. Use when designing, building or reviewing an endpoint.
---

# REST API

## URIs
Plural kebab-case nouns (`/users/123`, `/customer-orders`) · max one nesting level (`/users/1/orders`) · state as resource (`POST /sessions`) · unavoidable actions verb-last (`POST /orders/123/cancel`).

## Methods → success status
GET 200 · POST create 201 (+`Location`) / action 200 or 202 · PUT 200 · PATCH 200 · DELETE 204.

## Error statuses
400 malformed/DTO validation · 401 unauthenticated · 403 forbidden · 404 not found / other tenant · 409 conflict/duplicate/stale version · 422 business rule violation · 429 rate limit (+`Retry-After`) · 500 bug · 503 dependency down. Never 200 with an error. Format → nestjs-error-handling.

## Versioning
`enableVersioning({type: VersioningType.URI, defaultVersion: '1'})`; `@Controller({path, version: '1'})`; bump one route with `@Version('2')`. New version only for breaking changes (removed/renamed/retyped field, new required input, envelope change). Deprecate: keep old, Swagger `deprecated: true`, headers `Deprecation: true` + `Sunset: <date>`.

## Query syntax
`?sort=createdAt:desc,id:desc` · `?filter[status]=ACTIVE` · `?q=term` · `?search[name]=john` · pagination → nestjs-pagination. Whitelist sortable/filterable fields; unknown → 400.

## Idempotency
Critical POST (payment, order) requires `Idempotency-Key`: store key + request hash + response; replay on retry; same key, different body → 409.

## Responses
- Controllers return plain response DTOs; `ApiResponseInterceptor` wraps `{status: 'success', message, data, meta}` (lists also `pagination`). Never wrap manually twice.
- camelCase JSON, ISO-8601 UTC dates, BigInt IDs as strings, money as minor-unit int or decimal string. No Prisma rows, secrets or internal fields.

## Swagger
`interface/swagger/<x>.swagger.ts` exports `ApiDocOptions` objects; controller uses `@ApiDoc(xSwagger.op)`, `@ApiTags`, `@ApiBearerAuth()`. Document every success type and every error status.

## Endpoint checklist
noun URI · correct method/status · DTO validated · guard + permission · throttle if public/sensitive · paginated if list · Swagger complete · nothing internal leaked.

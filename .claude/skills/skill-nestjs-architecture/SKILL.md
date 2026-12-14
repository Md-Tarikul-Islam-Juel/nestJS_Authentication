---
name: nestjs-architecture
description: Clean Architecture layer rules, DI, module boundaries and NestJS 12 practices (scopes, config, lifecycle, events, observability). Use for design decisions or "where does this go".
---

# Architecture

> Code samples use placeholder names (`X_PORT`, `XAdapter`, `repo`) — replace with the real module's names; verify every import path exists.

## Layers — imports point inward only
| Layer | Holds | May import | Never imports |
|---|---|---|---|
| `domain/` | entities, VOs, enums, errors, ports | `common/errors` | NestJS, Prisma, libs, other layers |
| `application/` | use cases, services, commands, mappers, input/result types, `di-tokens.ts` | domain, UoW port | `platform/`, `infrastructure/`, `interface/`, Prisma, `HttpException` |
| `infrastructure/` | `*.adapter.ts` implementing ports, Prisma mappers | domain, `platform/`, Prisma | `interface/` |
| `interface/` | controllers, DTOs, swagger, module guards/interceptors | application services/mappers/types | use cases, infrastructure, Prisma |
| `platform/` | Prisma/Redis/JWT/queue/storage clients | libs | `modules/` |
| `common/` | filters, guards, logger, security, errors | `platform/` | module internals |

## Rules
- Outside world only via ports: `@Inject(X_PORT) x: XPort`; bind `{provide: X_PORT, useClass: XAdapter}`; env-specific adapter = `useFactory` + static imports.
- DTOs never enter application; use cases return entities or result types; controllers map.
- Below interface: throw `DomainError`, never `HttpException`.
- Transactions: `uow.withTransaction(tx => repo.withTx(tx).op())`; ports see `TransactionHandle = unknown`.
- One bounded context per module; cross-module only through exported service/port tokens.
- Barrels at layer boundaries only (→ nestjs-circular-dependency-resolver).

## NestJS 12
- `@Global()` only for Config/Logger/Prisma/Redis. Configurable modules via `ConfigurableModuleBuilder`. `AppModule` = imports + `APP_*` providers only.
- Singleton providers. Per-request data (user, orgId, requestId) via `AsyncLocalStorage`/`nestjs-cls`, not `Scope.REQUEST`.
- Config: `registerAs()` namespaces + boot validation (Joi ≥ 18 or Standard Schema) + `getOrThrow()`. `process.env` only in config files.
- Validation: class-validator + global `ValidationPipe`; don't mix with v12 Standard Schema on one route.
- Pipeline: Middleware → Guards (auth/permissions) → Interceptors (envelope, logging) → Pipes (validation) → Handler → Filters (errors).
- `enableShutdownHooks()`; close Prisma/Redis/BullMQ in `onModuleDestroy`; boot hooks idempotent; don't rely on cross-module hook order.
- Side effects: events in-process; must-not-lose work → BullMQ after commit or outbox; cron guarded against multi-replica runs. External calls: port + timeout + retry, never inside a transaction.
- Observability: JSON logs with requestId, no PII; OpenTelemetry/`@nestjs/observe`; Terminus `/health/live` + `/health/ready`.
- Runtime: Node ≥ 22.12 (ESM core), Express 5 routes (`*splat`), TypeScript 6 for `nest build`.
- No tests: this project has no test code. Never write `*.spec.ts`, `*.e2e-spec.ts`, test configs or test dependencies. Verify with `npx tsc --noEmit`, `npx eslint src` and `npm run build`.

## Never
`any` without reason · Prisma/Redis/SDK in a use case · logic in controllers · `require()` for DI · `(x as any).private` access · duplicate tx/non-tx code · unregistered providers · `Scope.REQUEST` for context · `@Global()` feature modules · `forwardRef` as a design fix.

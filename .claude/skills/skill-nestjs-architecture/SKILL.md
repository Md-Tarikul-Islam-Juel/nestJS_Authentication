---
name: nestjs-architecture
description: Clean Architecture, SOLID, DI, layer dependency rules, module boundaries and current NestJS 12 best practices (modules, provider scopes, config, request context, lifecycle/shutdown, events/queues, observability, testing) for this backend. Use for system design, "where does this logic go", or reviewing architectural violations.
---

# NestJS Clean Architecture

## Layers (dependencies point inward only)
`interface → application → domain ← infrastructure`

| Layer | Contains | May import | Must NOT import |
|---|---|---|---|
| `domain/` | entities, value objects, enums, errors, **ports** (interfaces) | `common/errors` only | NestJS, Prisma, any lib, other layers |
| `application/` | use cases, services, commands, mappers, input/result types, `di-tokens.ts` | domain, `common/persistence/uow` port | `platform/*`, `infrastructure/*`, `interface/*` (incl. DTOs), Prisma, HTTP exceptions |
| `infrastructure/` | `*.adapter.ts` implementing domain ports, Prisma mappers | domain, `platform/*`, Prisma | `interface/*` |
| `interface/` | controllers, request/response DTOs, swagger, guards/interceptors, validators | application services, mappers, input/result types | use cases directly, infrastructure, Prisma |
| `platform/` | technical building blocks (PrismaService, RedisService, JWT, queue) | libs | modules |
| `common/` | cross-cutting (filters, guards, logger, security, errors) | platform | modules' internals |

## Rules
- Application talks to the outside world **only through ports** injected by Symbol token: `@Inject(USER_REPOSITORY_PORT) repo: UserRepositoryPort`.
- Bind every port in the module: `{provide: TOKEN, useClass: Adapter}`. Pick env-specific adapters with `useFactory` + static imports (no `require()`).
- Use cases return application result types; controllers map/return them. DTO classes never enter application.
- Domain errors (`extends DomainError` with code + status) instead of `HttpException` below the interface layer.
- Transactions: `uow.withTransaction(tx => repo.withTx(tx).method())`; the tx type in ports is opaque (`TransactionHandle = unknown`).
- No reaching into other classes' private fields (`(x as any).field`) — add a port method instead.
- One bounded context per module; cross-module access only via exported services/ports, never another module's infrastructure.
- Barrel `index.ts` at layer boundaries; no circular imports (see `nestjs-circular-dependency-resolver`).

## NestJS 12 best practices
**Modules**
- Feature module per bounded context; export only the public service/port tokens. `@Global()` only for true infrastructure singletons (Config, Logger, Prisma, Redis) — never feature modules.
- Reusable/configurable modules via `ConfigurableModuleBuilder` (`forRoot`/`forRootAsync` with `useFactory` + `inject`) instead of hand-written dynamic modules.
- Keep `AppModule` a composition root: imports, global `APP_GUARD`/`APP_FILTER`/`APP_INTERCEPTOR`/`APP_PIPE` providers, nothing else.

**Providers & DI**
- Default singleton scope. Avoid `Scope.REQUEST` (it bubbles up the whole injection chain and costs performance); carry per-request data (user, orgId, requestId, locale) with `AsyncLocalStorage` (e.g. `nestjs-cls`).
- Tokens: `Symbol` constants in `di-tokens.ts`; interface-typed params always need `@Inject(TOKEN)` (TS interfaces don't exist at runtime). `useExisting` for aliases, `useFactory` for env-selected adapters.
- `@Optional()` only where absence is truly valid (v12 changed how it's inherited — be explicit on the subclass).
- Never inject `ModuleRef`/use `forwardRef` to hide a design problem (see circular-dependency skill).

**Config**
- `@nestjs/config` with namespaced `registerAs()` configs + boot-time validation (Standard Schema/Zod or Joi ≥ 18 under `validationOptions.libraryOptions`); read with `ConfigService.getOrThrow()`. No `process.env` outside config files; no fallback secrets.

**Validation & serialization**
- One approach per project: this codebase uses class-validator DTOs + global `ValidationPipe({whitelist, forbidNonWhitelisted, transform})`. v12 also supports Standard Schema (`@Body({schema})`, `StandardSchemaValidationPipe`) — don't mix both on the same route.
- Response shaping in mappers/response DTOs; never return entities or Prisma rows.

**Request pipeline order** (know where logic belongs)
`Middleware → Guards → Interceptors (before) → Pipes → Handler → Interceptors (after) → Exception filters`. Auth/permissions = guards; transform/logging/timing/envelope = interceptors; input validation = pipes; error formatting = one global filter.

**Lifecycle & shutdown**
- `app.enableShutdownHooks()`; close resources in `onModuleDestroy`/`beforeApplicationShutdown` (Prisma `$disconnect`, Redis `quit`, BullMQ workers, HTTP drain). Startup work in `onModuleInit`/`onApplicationBootstrap` must be idempotent and fast (seeders, permission sync).
- v12 orders lifecycle hooks by component hierarchy — don't rely on cross-module hook ordering.

**Async work & integration**
- In-process side effects: `@nestjs/event-emitter` domain events. Must-not-lose work (emails, webhooks): BullMQ queue, enqueued after DB commit (or transactional outbox). Scheduled jobs: `@nestjs/schedule`, guarded against running on every replica.
- External calls behind ports with timeouts, retries with backoff, and circuit breaking; never inside a DB transaction.
- `@nestjs/cqrs` only if a context genuinely needs separate read/write models — the use-case pattern is the default here.

**Observability**
- Structured JSON logs with `requestId`/`traceId`, no PII. Tracing/metrics via `@nestjs/observe` (v12, lifecycle-aware) or OpenTelemetry; health via `@nestjs/terminus` (`/health/live`, `/health/ready` checking DB/Redis).

**Runtime & tooling**
- Node ≥ 22.12 (v12 core packages are ESM; CommonJS apps keep working via `require(esm)`). Express 5 routing syntax (`*splat` wildcards). TypeScript 6 for `nest build`. Prefer `@nestjs/platform-fastify` only when throughput demands it.

**Testing**
- Unit-test domain and use cases with plain objects/fakes of ports (no Nest container). Integration: `Test.createTestingModule()` + `.overrideProvider(TOKEN).useValue(fake)`. E2E: real app + test DB/Redis. Port-based design is what makes these cheap.

## Principles (apply, don't recite)
- **SRP**: one reason to change per class. **OCP**: extend via new adapters/strategies. **LSP**: adapters honour the full port contract. **ISP**: small ports per capability (cache, session, jti…). **DIP**: depend on ports, not concretions.
- **DI**: never `new` a dependency inside a class (except value objects/entities). **KISS**: simplest design that meets requirements. **DRY**: one source of truth; extract shared logic only on the 2nd real duplicate.

## Red flags (fix on sight)
`any` without reason · Prisma/Redis in a use case · business logic in a controller · `require()` for DI · domain importing NestJS · duplicated tx/non-tx code paths · dead providers not registered in any module · `Scope.REQUEST` for request data · `process.env` outside config · `@Global()` feature modules · `forwardRef` as a fix · side effects inside transactions.

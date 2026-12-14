---
name: nestjs-architecture
description: Clean Architecture, SOLID, DI, layer dependency rules and module boundaries for this NestJS backend. Use for system design, "where does this logic go", or reviewing architectural violations.
---

# NestJS Clean Architecture

## Layers (dependencies point inward only)
`interface → application → domain ← infrastructure`

| Layer | Contains | May import | Must NOT import |
|---|---|---|---|
| `domain/` | entities, value objects, enums, errors, **ports** (interfaces) | `common/errors` only | NestJS, Prisma, any lib, other layers |
| `application/` | use cases, services, commands, mappers, input/result types, `di-tokens.ts` | domain, `common/persistence/uow` port | `platform/*`, `infrastructure/*`, `interface/*` (incl. DTOs), Prisma, HTTP exceptions |
| `infrastructure/` | `*.adapter.ts` implementing domain ports, Prisma mappers | domain, `platform/*`, Prisma | `interface/*` |
| `interface/` | controllers, request/response DTOs, swagger, guards/interceptors, validators | application (services/use cases) | infrastructure, Prisma |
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

## Principles (apply, don't recite)
- **SRP**: one reason to change per class. **OCP**: extend via new adapters/strategies. **LSP**: adapters honour the full port contract. **ISP**: small ports per capability (cache, session, jti…). **DIP**: depend on ports, not concretions.
- **DI**: never `new` a dependency inside a class (except value objects/entities). **KISS**: simplest design that meets requirements. **DRY**: one source of truth; extract shared logic only on the 2nd real duplicate.

## Red flags (fix on sight)
`any` without reason · Prisma/Redis in a use case · business logic in a controller · `require()` for DI · domain importing NestJS · duplicated tx/non-tx code paths · dead providers not registered in any module.

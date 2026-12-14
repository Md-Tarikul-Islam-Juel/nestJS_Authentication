---
name: architecture_principles
description: Clean Architecture, SOLID, KISS, DRY, Dependency Injection patterns for NestJS backend development
---

# 🧱 Architecture & Principles

## Clean Architecture

### Layers & Dependency Rule

```
interface/  →  application/  →  domain/  ←  infrastructure/
(HTTP)         (use cases)      (pure)      (adapters)
```

Source-code dependencies point **inward** only. The domain knows nothing about Nest, Prisma, Redis or HTTP.

| Layer | Contains | May import | Must never import |
|---|---|---|---|
| `domain/` | Entities, Value Objects, `DomainError`s, Ports (`*.port.ts`), policies, enums | other `domain/` files, `@common/errors` | `@nestjs/*`, `@prisma/client`, `application/`, `infrastructure/`, `interface/` |
| `application/` | Use cases, facade + shared services, Commands/Queries, mappers, input/result types, DI tokens | `domain/`, `@common/*` ports and utils | `infrastructure/`, `interface/`, `PrismaService`, Express |
| `infrastructure/` | Adapters implementing ports (Prisma repositories, Redis, JWT, mail, storage), Prisma mappers | `domain/`, `@platform/*`, external SDKs | `interface/` |
| `interface/` | Controllers, DTOs, guards, decorators, interceptors, Swagger options | `application/` (services, commands, mappers, types) | `infrastructure/`, repositories, use cases directly |

### Request Flow

```
Controller ── DTO → Command.fromInput() ──► Service ──► UseCase ──► Port ◄── Adapter
     ▲                                                     │
     └──────────── Mapper ◄── Entity / result ─────────────┘
```

### Dependency Injection
- Ports are injected by **Symbol tokens** (`application/di-tokens.ts`) because TypeScript interfaces do not exist at runtime: `@Inject(USER_REPOSITORY_PORT) repo: UserRepositoryPort`.
- Modules bind `{ provide: X_PORT, useClass: XAdapter }` and export only what other modules need.

### Module Boundaries
- One bounded context per module (`src/modules/<name>/`); other modules import it only through its `index.ts` public API.
- Cross-cutting, non-business code lives in `src/common/` (errors, filters, pagination, security, logger) and technical clients in `src/platform/` (Prisma, Redis, queue, storage).
- `common/` and `platform/` never import from `modules/`.
- Needing another module's data → define a port in **your** domain; its adapter calls the other module's exported service.
- Side effects across modules → domain events or a queue/outbox, not direct calls inside a transaction.

### Data & IDs
- Snowflake `BigInt` ids generated in use cases; serialized as strings in JSON.
- Writes spanning several repositories go through the Unit of Work (`withTransaction` + `repo.withTx(tx)`).

### Errors
- Domain/application throw `DomainError` subclasses; one global filter renders RFC 9457 Problem Details.

### Verification (no tests in this project)
- This project has no test code: never write `*.spec.ts`, `*.e2e-spec.ts`, test configs or test dependencies.
- Verify changes with `npx tsc --noEmit`, `npx eslint src` and `npm run build`, plus a boot check (`node dist/main`) when DI wiring changes.

## SOLID Principles:

**S — SRP (Single Responsibility Principle)** → One reason to change per class/function.  
(Keywords: cohesion, maintainability, clarity, modularity).

**O — OCP (Open/Closed Principle)** → Open for extension, closed for modification.  
(Keywords: strategy pattern, plug-in, extensibility).

**L — LSP (Liskov Substitution Principle)** → Subclasses should fully replace base classes without altering behavior.  
(Keywords: inheritance integrity, contract consistency).

**I — ISP (Interface Segregation Principle)** → Prefer many small, focused interfaces.  
(Keywords: decoupling, minimal API, specialization).

**D — DIP (Dependency Inversion Principle)** → Depend on abstractions, not concrete implementations.  
(Keywords: inversion of control, ports/adapters, decoupling, testability).

**DI (Dependency Injection)** → Inject dependencies instead of creating them directly.  
(Keywords: IoC container, inversion of control, testability, mocking, loose coupling).

**KISS (Keep It Simple, Stupid)** → Prioritize clarity, readability, and simplicity over over-engineering.  
(Keywords: maintainability, minimalism, cognitive load, clean code).

**DRY (Don't Repeat Yourself)** → Eliminate duplicated logic; centralize shared code in reusable modules or utilities.  
(Keywords: reusability, abstraction, single source of truth, consistency).

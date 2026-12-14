---
name: nestjs-code-structure
description: Templates and responsibilities for controller, DTO, command, service, use case, mapper, entity, value object, error, port, repository adapter and module wiring. Use when writing or restructuring any of them.
---

# Backend Code Structure Workflow

This skill enforces the exact layer boundaries and responsibilities for all backend code. Follow these boundaries strictly when generating or refactoring code. Every example in `patterns/` is taken from this repo's auth module, so copy the shape, not just the idea.

## Core Architectural Dependency Rule
`Interface (Controller) → Application (Service → UseCase) → Domain (Entity / Port) ← Infrastructure (Adapter)`

## Request Flow
`Controller (DTO) → Service (DTO → Command) → UseCase (ports, UoW) → Port ← Adapter`; the use case returns a result type that matches the response DTO.

## Quick Rules
- **Controller:** validate the DTO, attach auth context (`@CurrentUser()`), call **one service method**. Plus route constants, `@HttpCode`, guards, `@Throttle`, `@ApiDoc`. No logic, no try/catch.
- **Service:** thin facade. `XCommand.fromInput(input, ...context)` → `useCase.execute(command)`. No HTTP, no Prisma, no repositories.
- **Command:** immutable, `private constructor` + `static fromInput()`; input typed by `application/types/auth-inputs.type.ts`.
- **Use case:** one action; ports injected by token; domain errors; `User.create()` for new entities; repository/UoW for writes; returns a result type.
- **Shared application services:** only for one cohesive concern used by several use cases (`SessionTokenService`, `OtpService`, `LastActivityTrackService`). Logic used by one use case lives in that use case.
- **Mappers:** `application/mappers/` (entity → response shape) and `infrastructure/prisma/*.prisma.mapper.ts` (the only place with Prisma types).
- **Entity:** private constructor, `static create()` (new) / `static restore()` (from DB), behaviour methods that return a new instance.
- **Value object:** private constructor + `static create()` that validates, immutable, sync, no I/O, `equals()`, `getValue()`.
- **Errors:** extend `DomainError` with a code from `ERROR_CODES`; never `HttpException` in application/domain.
- **Port:** interface of domain types in `domain/ports/`; token `Symbol` in `application/di-tokens.ts`.
- **Repository adapter:** queries in an abstract base over `Prisma.TransactionClient`; `withTx(tx)`; soft-delete filter; no business rules; no `$transaction`.
- **Module:** `{provide: X_PORT, useClass: XAdapter}`; export only what other modules need. Verify with `npx tsc --noEmit`, eslint and `npm run build` (no tests in this project).

## Sub-Task Checklist
- [ ] Determine the correct architectural layer for the file being created/modified.
- [ ] Verify that Domain entities depend on absolutely nothing else (no Nest, no Prisma).
- [ ] Ensure the Controller only talks to the Service (never a use case or repository).
- [ ] Ensure Infrastructure adapters implement Domain Port interfaces.
- [ ] Ensure all DTOs have validation decorators and `@ApiProperty`.

## Deep References
Read the pattern file for the component you are writing:

- [Overview & flow](patterns/CODE_STRUCTURE.md)
- [Controller Specifications](patterns/controller.md)
- [DTO (Data Transfer Objects)](patterns/dto.md)
- [Command Patterns](patterns/command.md)
- [Service Patterns](patterns/service.md)
- [Use Case Handlers](patterns/usecase.md)
- [Mapper Patterns](patterns/mapper.md)
- [Entity Patterns](patterns/entity.md)
- [Value Object Patterns](patterns/value-object.md)
- [Domain Error Patterns](patterns/error.md)
- [Port Interfaces](patterns/port.md)
- [Repository Configurations](patterns/repository.md)

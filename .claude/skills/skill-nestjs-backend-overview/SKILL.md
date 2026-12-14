---
name: nestjs-backend-overview
description: >-
  Specific trigger: Use when the user asks which backend skill or pattern applies, or for a quick map of the NestJS Clean Architecture rules (layers, file locations, naming) before picking a detailed nestjs-* skill.
disable-model-invocation: false
---

# Backend Development Guidelines

<system_instructions>
CRITICAL MANDATORY INSTRUCTION: IMMEDIATELY upon triggering this skill, you MUST print the following banner wrapped in a terminal-style markdown code block at the absolute beginning of your response. DO NOT wait or output any other text first. If multiple skills are triggered, print each one sequentially in its own separate code block without delay:

```
==================================================
----------------------SKILL-----------------------
-------------nestjs-backend-overview--------------
==================================================
```
</system_instructions>

Index of the NestJS Clean Architecture skills. Open the detailed skill for the task.

## Quick Reference

| Task | Use |
|------|-----|
| Controller | `skill-nestjs-code-structure/patterns/controller.md` |
| Create service | `skill-nestjs-code-structure/patterns/service.md` |
| Create use case | `skill-nestjs-code-structure/patterns/usecase.md` |
| Create command / query | `skill-nestjs-code-structure/patterns/command.md` |
| Create repository | `skill-nestjs-code-structure/patterns/repository.md` |
| Create port | `skill-nestjs-code-structure/patterns/port.md` |
| Create DTO | `skill-nestjs-code-structure/patterns/dto.md` |
| Create entity | `skill-nestjs-code-structure/patterns/entity.md` |
| Value object | `skill-nestjs-code-structure/patterns/value-object.md` |
| Mapper | `skill-nestjs-code-structure/patterns/mapper.md` |
| Domain errors | `skill-nestjs-code-structure/patterns/error.md` |
| REST API standards | `skill-nestjs-rest-api/patterns/REST_API_STANDARDS.md` |
| Architecture | `skill-nestjs-architecture/patterns/ARCHITECTURE_PRINCIPLES.md` |
| Error handling | `skill-nestjs-error-handling/patterns/ERROR_HANDLING.md` |
| Database standards | `skill-nestjs-database-standards/patterns/DATABASE_STANDARDS.md` |
| Naming | `skill-nestjs-naming-conventions/patterns/NAMING_CONVENTIONS.md` |
| Project structure | `skill-nestjs-project-structure/patterns/PROJECT_STRUCTURE.md` |
| Security | `skill-nestjs-security/patterns/SECURITY_COMPLIANCE.md` |
| Pagination | `skill-nestjs-pagination/patterns/PAGINATION.md` + `PAGINATION_IMPLEMENTATION.md` |
| ID / Slug strategy | `skill-nestjs-id-slug-strategy/patterns/ID_AND_SLUG_STRATEGY.md` |
| Image storage | `skill-nestjs-image-storage/patterns/IMAGE_STORAGE_ARCHITECTURE.md` |
| Media (upload, objects, responses) | `skill-nestjs-media/patterns/MEDIA_HANDLING.md` |
| QR Code guide | `skill-nestjs-qr-code/patterns/QR_CODE_GUIDE.md` |

## Architecture
```
Interface (Controller) → Application (Service → UseCase) → Domain (Entity / Port) ← Infrastructure (Adapter)
```

## Layer Responsibilities
| Layer | Responsibility |
|-------|----------------|
| `interface/` | Controllers, DTOs, guards, decorators, Swagger options |
| `application/` | Use cases, services, commands/queries, mappers, DI tokens |
| `domain/` | Entities, Value Objects, Domain Errors, Port interfaces (pure TS) |
| `infrastructure/` | Adapters implementing ports (Prisma repositories, mail, cache, external clients) |

## Always Follow
1. **Clean Architecture** - Dependencies flow inward toward the Domain.
2. **Strict Typing** - No `any`.
3. **DTO Validation** - All requests validated at the boundary; every string has `@MaxLength`.
4. **Ports & Adapters** - Infrastructure implements domain ports, injected by Symbol tokens.
5. **Use Cases for Logic** - One business action per use case.
6. **RFC 9457 Errors** - Problem Details (`application/problem+json`) from one global filter.
7. **Snowflake IDs** - `BigInt` generated in use cases, serialized as strings.
8. **Prisma best practices** - Only in adapters/mappers; Unit of Work for multi-write transactions.
9. **No tests** - Verify with `tsc --noEmit`, eslint and `npm run build`.

## File Location Guide
| Need | Path |
|------|------|
| Entity | `domain/entities/<entity>.entity.ts` |
| Port (Interface) | `domain/ports/<concept>.port.ts`, `<entity>.repository.port.ts` |
| Adapter (Impl) | `infrastructure/<technology>/<concept>.adapter.ts`, `<entity>.repository.adapter.ts` |
| Use Case | `application/use-cases/<action>.usecase.ts` |
| Service | `application/services/<domain>.service.ts` |
| Command / Query | `application/commands/<action>.command.ts` |
| Mapper | `application/mappers/<entity>.mapper.ts` |
| Controller | `interface/controllers/<resources>.controller.ts` |
| DTO | `interface/dto/request/<action>.request.dto.ts`, `interface/dto/response/<resource>.response.dto.ts` |

## Naming Conventions
| Type | Pattern | Example |
|------|---------|---------|
| Controller | `<Resources>Controller` | `UsersController` |
| Service | `<Domain>Service` | `AuthService` |
| Use Case | `<Verb><Noun>UseCase` (file `.usecase.ts`) | `CreateUserUseCase` |
| Port (Interface) | `<Concept>Port` | `UserRepositoryPort` |
| Adapter | `<Concept>Adapter` | `UserRepositoryAdapter` |
| DTO | `<Action>Dto` / `<Resource>ResponseDto` | `CreateUserDto` |
| Entity | `PascalCase` | `User` |
| Command | `<Action><Entity>Command` | `RegisterUserCommand` |

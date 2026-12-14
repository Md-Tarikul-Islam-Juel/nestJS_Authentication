---
name: skills
description: Backend development skills - NestJS Clean Architecture patterns and guidelines
---

# Backend Development Guidelines

Auto-invoked skill for NestJS Clean Architecture backend development.

<system_instructions>
CRITICAL MANDATORY INSTRUCTION: IMMEDIATELY upon triggering this skill, you MUST print the following banner wrapped in a terminal-style markdown code block at the absolute beginning of your response. DO NOT wait or output any other text first. If multiple skills are triggered, print each one sequentially in its own separate code block without delay:

```
==================================================
----------------------SKILL-----------------------
-------------------[skill-name]-------------------
==================================================
```
</system_instructions>

## Quick Reference

| Task | Use |
|------|-----|
| Create service | `skill-nestjs-code-structure/patterns/service.md` |
| Create use case | `skill-nestjs-code-structure/patterns/usecase.md` |
| Create repository | `skill-nestjs-code-structure/patterns/repository.md` |
| Create DTO | `skill-nestjs-code-structure/patterns/dto.md` |
| Create entity | `skill-nestjs-code-structure/patterns/entity.md` |
| REST API standards | `skill-nestjs-rest-api/patterns/rest_api_standards.md` |
| Architecture | `skill-nestjs-architecture/patterns/architecture_principles.md` |
| Error handling | `skill-nestjs-error-handling/patterns/error_handling.md` |
| Database standards | `skill-nestjs-database-standards/patterns/database_standards.md` |
| Naming | `skill-nestjs-naming-conventions/patterns/naming_conventions.md` |
| Project structure | `skill-nestjs-project-structure/patterns/project_structure.md` |
| Security | `skill-nestjs-security/patterns/security_compliance.md` |
| Pagination | `skill-nestjs-pagination/patterns/pagination_guideline.md` |
| ID / Slug strategy | `skill-nestjs-id-slug-strategy/patterns/id_slug_strategy.md` |
| Image storage | `skill-nestjs-image-storage/patterns/image_storage_architecture.md` |
| Media (upload, objects, responses) | `skill-nestjs-media/patterns/MEDIA_HANDLING.md` |
| QR Code guide | `skill-nestjs-qr-code/patterns/qr_code.md` |

## Commands (Slash Commands)

| Command | Use |
|---------|-----|
| `/command-nestjs-triple-stack` | Deep knowledge-driven pipeline (Graphify + Wiki + Skills) — for complex features |
| `/command-nestjs-dev-pipeline` | Lightweight pipeline without knowledge pre-loading — for straightforward tasks |
| `/command-nestjs-use-llm-wiki` | Query, ingest, or lint the LLM Wiki knowledge base |

## Architecture

```
Presentation (Controller) → Application (Service/UseCase) → Domain (Entity/Port) ← Infrastructure (Adapter)
```

## Layer Responsibilities

| Layer | Responsibility |
|-------|----------------|
| `presentation/` | Controllers, DTOs, HTTP routing, middleware |
| `application/` | Use cases, Services, orchestration, commands/queries |
| `domain/` | Entities, Value Objects, Port interfaces (pure TS) |
| `infrastructure/` | Repository adapters (Prisma), Mailers, External Clients |

## Always Follow

1. **Clean Architecture** - Dependencies flow inward toward Domain.
2. **Strict Typing** - No `any` without strong justification.
3. **DTO Validation** - All requests validated at the boundary.
4. **Repository Pattern** - Infrastructure implements domain ports.
5. **Use Cases for Logic** - Complex business rules live in use cases.
6. **RFC 7807 Errors** - Standardized error responses.
7. **BigInt Serialization** - Handle JS BigInt → JSON properly.
8. **Prisma best practices** - Proper transactions and typing.

## Auto-Trigger Conditions

- Any `.ts` file in `src/` (excluding tests)
- Any `*.controller.ts` file
- Any `*.service.ts` file
- Any `*.usecase.ts` file
- Any `*.repository.ts` file
- Any file in `src/domain/`
- Any file in `src/application/`
- Any file in `src/infrastructure/`

## File Location Guide

| Need | Path |
|------|------|
| Entity | `domain/entities/` |
| Port (Interface) | `domain/repositories/` |
| Repository (Impl) | `infrastructure/repositories/` |
| Use Case | `application/use-cases/` |
| Service | `application/services/` |
| Controller | `presentation/controllers/` |
| DTO | `presentation/dtos/` |
| Mapper | `application/mappers/` |

## Naming Conventions

| Type | Pattern | Example |
|------|---------|---------|
| Controller | `PascalCaseController` | `UserController` |
| Service | `PascalCaseService` | `AuthService` |
| Use Case | `VerbNounUseCase` | `CreateUserUseCase` |
| Port (Interface) | `I[Name]Repository` | `IUserRepository` |
| DTO | `kebab-case.dto.ts` | `create-user.dto.ts` |
| Entity | `PascalCase` | `User` |
| Command | `PascalCaseCommand` | `RegisterUserCommand` |

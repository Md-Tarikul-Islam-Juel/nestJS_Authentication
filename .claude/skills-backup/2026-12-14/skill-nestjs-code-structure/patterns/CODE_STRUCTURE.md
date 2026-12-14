---
name: code_structure
description: Code structure patterns - controller, dto, command, service, usecase, mapper, entity, value-object, error, port, repository for NestJS Clean Architecture
---

# Code Structure

Clean Architecture patterns for NestJS, based on the auth module (`src/modules/auth`).

## Complete Flow

```
HTTP Request
    ↓
[Interface Layer]          interface/
    Controller ← Request DTO (validated by the global ValidationPipe)
    ↓
[Application Layer]        application/
    Service → Command.fromInput(dto, ...context) → UseCase
                                                     ↓ ports (by DI token)
                                                   Result type (≈ Response DTO shape)
                                                     ↑ Mapper (entity → response fields)
    ↓
[Domain Layer]             domain/
    Entity · Value Object · Domain Error · Port (interface)
    ↑
[Infrastructure Layer]     infrastructure/
    Adapter implements Port (Prisma repository, Redis cache, JWT, mail, ...)
```

Errors never flow back as return values: use cases throw `DomainError`s, the global `ProblemDetailsFilter` turns them into HTTP responses.

## Quick Reference

| Layer          | Component    | Folder                                     | File                               |
| -------------- | ------------ | ------------------------------------------ | ---------------------------------- |
| Interface      | Controller   | `interface/controllers/`                   | [controller.md](controller.md)     |
| Interface      | DTO          | `interface/dto/request\|response/`         | [dto.md](dto.md)                   |
| Application    | Service      | `application/services/`                    | [service.md](service.md)           |
| Application    | Use Case     | `application/use-cases/`                   | [usecase.md](usecase.md)           |
| Application    | Command      | `application/commands/`                    | [command.md](command.md)           |
| Application    | Mapper       | `application/mappers/`                     | [mapper.md](mapper.md)             |
| Domain         | Entity       | `domain/entities/`                         | [entity.md](entity.md)             |
| Domain         | Value Object | `domain/value-objects/`                    | [value-object.md](value-object.md) |
| Domain         | Error        | `domain/errors/`                           | [error.md](error.md)               |
| Domain         | Port         | `domain/ports/`                            | [port.md](port.md)                 |
| Infrastructure | Repository   | `infrastructure/prisma/`                   | [repository.md](repository.md)     |

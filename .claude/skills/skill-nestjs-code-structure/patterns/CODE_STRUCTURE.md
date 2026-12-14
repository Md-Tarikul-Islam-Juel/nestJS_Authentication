---
name: code_structure
description: Code structure patterns - service, usecase, repository, controller, dto, command, mapper, value-object, entity, error, port for NestJS Clean Architecture
---

# Code Structure

Clean Architecture patterns for NestJS - complete layer structure based on the auth module.

## Complete Flow

```
HTTP Request
    ↓
[Interface Layer]        interface/
    Controller ← Request DTO (validated by the global ValidationPipe)
    Controller → Command.fromInput(dto, ...authContext)
    ↓
[Application Layer]      application/
    Service → UseCase.execute(command)
                 ↓ ports (injected by Symbol token)
    ← Domain Entity / result
    ↓
[Interface Layer]
    Controller → Mapper → Response DTO
    ↓
[Domain Layer]           domain/          Entity · Value Object · DomainError · Port
    ↑
[Infrastructure Layer]   infrastructure/  Adapter implements Port (Prisma, Redis, JWT, mail)
```

Errors are thrown as `DomainError`s and rendered by the global filter as RFC 9457 Problem Details.

## Quick Reference

| Layer          | Component    | Folder                               | File                               |
| -------------- | ------------ | ------------------------------------ | ---------------------------------- |
| Interface      | Controller   | `interface/controllers/`             | [controller.md](controller.md)     |
| Interface      | DTO          | `interface/dto/request\|response/`   | [dto.md](dto.md)                   |
| Application    | Service      | `application/services/`              | [service.md](service.md)           |
| Application    | Use Case     | `application/use-cases/`             | [usecase.md](usecase.md)           |
| Application    | Command      | `application/commands/`              | [command.md](command.md)           |
| Application    | Mapper       | `application/mappers/`               | [mapper.md](mapper.md)             |
| Domain         | Entity       | `domain/entities/`                   | [entity.md](entity.md)             |
| Domain         | Value Object | `domain/value-objects/`              | [value-object.md](value-object.md) |
| Domain         | Error        | `domain/errors/`                     | [error.md](error.md)               |
| Domain         | Port         | `domain/ports/`                      | [port.md](port.md)                 |
| Infrastructure | Repository   | `infrastructure/prisma/`             | [repository.md](repository.md)     |

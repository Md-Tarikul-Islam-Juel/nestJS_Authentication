---
name: code_structure
description: Code structure patterns - service, usecase, repository, controller, dto, command, mapper, value-object, entity, error, port for NestJS Clean Architecture
---

# Code Structure

Clean Architecture patterns for NestJS - complete layer structure based on auth module.

## Complete Flow

```
HTTP Request
    ↓
[Interface Layer]
    Controller → DTO (Request)
    ↓
[Application Layer]
    Service → Command (fromDto) → UseCase → Repository
                                          ↓
                                        Mapper
                                          ↓
                                    DTO (Response)
    ↓
[Domain Layer]
    ↓
[Infrastructure Layer]

```

## Quick Reference

| Layer          | Component    | File                               |
| -------------- | ------------ | ---------------------------------- |
| Interface      | Controller   | [controller.md](controller.md)     |
| Interface      | DTO          | [dto.md](dto.md)                   |
| Application    | Service      | [service.md](service.md)           |
| Application    | Use Case     | [usecase.md](usecase.md)           |
| Application    | Command      | [command.md](command.md)           |
| Application    | Mapper       | [mapper.md](mapper.md)             |
| Domain         | Entity       | [entity.md](entity.md)             |
| Domain         | Value Object | [value-object.md](value-object.md) |
| Domain         | Error        | [error.md](error.md)               |
| Domain         | Port         | [port.md](port.md)                 |
| Infrastructure | Repository   | [repository.md](repository.md)     |

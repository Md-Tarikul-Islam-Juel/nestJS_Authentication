---
name: naming_conventions
description: File naming, class naming, variable naming, REST API naming conventions for NestJS
---

# Naming Conventions

---

## 1) Global Rules

| Thing                  | Convention                                   | Examples                                      |
| ---------------------- | -------------------------------------------- | --------------------------------------------- |
| Folders & Files        | `kebab-case`                                 | `user-profile/`, `register-user.usecase.ts`   |
| Classes / Types        | `PascalCase`                                 | `User`, `RegisterUserUseCase`, `UserResult`   |
| Functions / Variables  | `camelCase`                                  | `hashPassword()`, `usersService`              |
| Constants              | `SCREAMING_SNAKE_CASE`                       | `MAX_PAGE_LIMIT`, `USER_REPOSITORY_PORT`      |
| Enums                  | `PascalCase` + `SCREAMING_SNAKE_CASE` values | `Role.ADMIN`, `UserStatus.ACTIVE`             |
| Migrations             | Prisma-generated folder + snake_case name    | `prisma/migrations/20251030112233_add_users_table/migration.sql` |

---

## 2) Bounded Context / Module Naming

```
modules/
  users/
  auth/
  billing/
```

✅ Short nouns naming the business capability (plural for resource collections: `users`, `orders`; capability names stay as-is: `auth`, `billing`).
❌ Avoid: `user-management/`, `authorization-system/`

---

## 3) Clean Architecture Layer Naming

| Layer              | Folder            | File suffixes                                                                   | Example                          |
| ------------------ | ----------------- | ------------------------------------------------------------------------------- | -------------------------------- |
| **Domain**         | `domain/`         | `.entity.ts`, `.vo.ts`, `.policy.ts`, `.port.ts`, `.repository.port.ts`, `.error.ts`, `.enum.ts` | `user.entity.ts`  |
| **Application**    | `application/`    | `.usecase.ts`, `.service.ts`, `.command.ts`, `.query.ts`, `.mapper.ts`, `-inputs.type.ts`, `-results.type.ts` | `register-user.usecase.ts` |
| **Infrastructure** | `infrastructure/` | `.adapter.ts`, `.repository.adapter.ts`, `.prisma.mapper.ts`, `.uow.adapter.ts` | `user.repository.adapter.ts`     |
| **Interface**      | `interface/`      | `.controller.ts`, `.request.dto.ts`, `.response.dto.ts`, `.swagger.ts`, `.guard.ts`, `.decorator.ts` | `users.controller.ts` |

---

## 4) Domain Layer Naming

| Item            | File Pattern                    | Example                         |
| --------------- | ------------------------------- | ------------------------------- |
| Entity          | `<resource>.entity.ts`          | `user.entity.ts`                |
| Value Object    | `<concept>.vo.ts`               | `email.vo.ts`, `password.vo.ts` |
| Domain Policy   | `<rule>.policy.ts`              | `password.policy.ts`            |
| Repository Port | `<resource>.repository.port.ts` | `user.repository.port.ts` → `UserRepositoryPort` |
| Other Port      | `<concept>.port.ts`             | `otp-cache.port.ts` → `OtpCachePort` |
| Domain Error    | `<condition>.error.ts`          | `email-already-exists.error.ts` → `EmailAlreadyExistsError` |

Ports live in `domain/ports/`.

---

## 5) Application Layer Naming

| Item              | File Pattern                    | Example                          |
| ----------------- | ------------------------------- | -------------------------------- |
| Write Use Case    | `<verb>-<resource>.usecase.ts`  | `register-user.usecase.ts` → `RegisterUserUseCase` |
| Read Use Case     | `<query>.usecase.ts`            | `get-user-by-id.usecase.ts` → `GetUserByIdUseCase` |
| Command / Query   | `<action>.command.ts` / `.query.ts` | `register-user.command.ts` → `RegisterUserCommand` |
| Input / Result type | `<module>-inputs.type.ts` / `-results.type.ts` | `auth-inputs.type.ts` |
| Service           | `<domain>.service.ts`           | `users.service.ts` → `UsersService` |
| Mapper            | `<resource>.mapper.ts`          | `user.mapper.ts` → `UserMapper`  |
| DI tokens         | `di-tokens.ts`                  | `USER_REPOSITORY_PORT = Symbol('UserRepositoryPort')` |
| Unit of Work Port | `uow.port.ts` (in `common/persistence/uow/`) | `UnitOfWorkPort`  |

---

## 6) Infrastructure Layer Naming

> In Hexagonal Architecture every infrastructure class **is** an adapter — it implements a port.
> Every infrastructure file ends with `.adapter.ts` (Prisma mappers end with `.prisma.mapper.ts`).
> The adapter uses the **same concept name** as its port: `<x>.port.ts` ↔ `<x>.adapter.ts`.

| Adapter Type               | File Pattern                       | Example                                 |
| -------------------------- | ---------------------------------- | --------------------------------------- |
| Repository Adapter         | `<resource>.repository.adapter.ts` | `user.repository.adapter.ts` → `UserRepositoryAdapter` |
| ORM Mapper                 | `<resource>.prisma.mapper.ts`      | `user.prisma.mapper.ts` → `UserPrismaMapper` |
| UoW Adapter                | `<technology>.uow.adapter.ts`      | `prisma.uow.adapter.ts` → `PrismaUowAdapter` |
| Service / External Adapter | `<concept>.adapter.ts`             | `otp-cache.adapter.ts` → `OtpCacheAdapter` (implements `OtpCachePort`) |

---

## 7) Interface / Controller Layer Naming

| Item             | File Pattern                        | Example                              |
| ---------------- | ----------------------------------- | ------------------------------------ |
| Controller       | `<resources>.controller.ts`         | `users.controller.ts` → `UsersController` |
| Request DTO      | `<action>.request.dto.ts`           | `create-user.request.dto.ts` → `CreateUserDto` |
| Query DTO        | `<action>.query.dto.ts`             | `list-users.query.dto.ts` → `ListUsersQueryDto` |
| Response DTO     | `<resource>.response.dto.ts`        | `user.response.dto.ts` → `UserResponseDto` |
| Swagger options  | `<resources>.swagger.ts`            | `users.swagger.ts` → `usersSwagger`  |

---

## 8) Database Naming

See `skill-nestjs-database-standards`: models `PascalCase` singular, tables `snake_case` plural via `@@map`, columns `snake_case` via `@map`, indexes `idx_<table>_<cols>` and unique constraints `unq_<table>_<cols>` via `map:`.

---

## 9) Commit Style (Conventional Commits)

```
feat: add register-user use case
fix: correct prisma rollback behavior
refactor: extract password policy
docs: update naming conventions
```

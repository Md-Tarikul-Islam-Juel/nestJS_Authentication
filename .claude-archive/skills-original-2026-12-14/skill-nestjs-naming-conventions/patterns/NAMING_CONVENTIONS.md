# Naming Conventions

---
name: naming_conventions
description: File naming, class naming, variable naming, REST API naming conventions for NestJS
---

---

## 1) Global Rules

| Thing                  | Convention                                   | Examples                                    |
| ---------------------- | -------------------------------------------- | ------------------------------------------- |
| Folders & Files        | `kebab-case`                                 | `user-profile/`, `register-user.usecase.ts` |
| Classes / Types        | `PascalCase`                                 | `User`, `PasswordPolicyService`, `UserView` |
| Functions / Variables  | `camelCase`                                  | `hashPassword()`, `userService`             |
| Constants              | `SCREAMING_SNAKE_CASE`                       | `MAX_PAGE_LIMIT`, `HTTP_TIMEOUT_MS`         |
| Enums                  | `PascalCase` + `SCREAMING_SNAKE_CASE` values | `Role.ADMIN`, `UserStatus.ACTIVE`           |
| Tests                  | Mirror SUT + `.spec.ts`                      | `register-user.usecase.spec.ts`             |
| Migrations / SQL files | Timestamped kebab                            | `20251030T112233-add-user-table.sql`        |

---

## 2) Bounded Context / Module Naming

```
modules/
  users/
  auth/
  billing/
```

✅ Always **plural nouns**.  
❌ Avoid: `user-management/`, `authorization-system/`

---

## 3) Clean Architecture Layer Naming

| Layer              | Folder            | Naming Rules                                                                       | Example                     |
| ------------------ | ----------------- | ---------------------------------------------------------------------------------- | --------------------------- |
| **Domain**         | `domain/`         | `.entity.ts`, `.vo.ts`, `.service.ts`, `.repository.port.ts`, `.error.ts`, `.enum.ts` | `user.entity.ts`            |
| **Application**    | `application/`    | `.use-case.ts`, `.dto.ts`, `.mapper.ts`, `.command.ts`, `.view.ts`                  | `register-user.use-case.ts` |
| **Infrastructure** | `infrastructure/` | `.prisma.repository.ts`, `.prisma.mapper.ts`, `.uow.ts`, `.adapter.ts`, `.port.ts`  | `user.prisma.repository.ts` |
| **Interface**      | `interface/`      | `.controller.ts`, `.swagger.ts`                                                     | `users.controller.ts`       |

---

## 4) Domain Layer Naming

| Item            | File Pattern                    | Example                         |
| --------------- | ------------------------------- | ------------------------------- |
| Entity          | `<resource>.entity.ts`          | `user.entity.ts`                |
| Value Object    | `<concept>.vo.ts`               | `email.vo.ts`, `password.vo.ts` |
| Domain Service  | `<rule>-policy.service.ts`      | `password-policy.service.ts`    |
| Repository Port | `<resource>.repository.port.ts` | `user.repository.port.ts`       |
| Domain Error    | `<condition>.error.ts`          | `email-already-taken.error.ts`  |

---

## 5) Application Layer Naming

| Item              | File Pattern                   | Example                     |
| ----------------- | ------------------------------ | --------------------------- |
| Write Use Case    | `<verb>-<resource>.usecase.ts` | `register-user.usecase.ts`  |
| Read Use Case     | `<query>.usecase.ts`           | `get-user-by-id.usecase.ts` |
| Input DTO         | `<action>.dto.ts`              | `register-user.dto.ts`      |
| Mapper            | `<resource>.mapper.ts`         | `user.mapper.ts`            |
| Unit of Work Port | `uow.port.ts`                  | `uow.port.ts`               |

---

## 6) Infrastructure Layer Naming

> In Hexagonal Architecture every infrastructure class **is** an adapter — it implements a port.  
> All infrastructure files must end with `.adapter.ts`.

| Adapter Type              | File Pattern                               | Example                          |
| ------------------------- | ------------------------------------------ | -------------------------------- |
| Repository Adapter        | `<resource>.repository.adapter.ts`         | `user.repository.adapter.ts`     |
| ORM Mapper                | `<resource>.prisma.mapper.ts`              | `user.prisma.mapper.ts`          |
| UoW Adapter               | `<technology>.uow.adapter.ts`              | `prisma.uow.adapter.ts`          |
| Service / External Adapter | `<resource>.<purpose>.adapter.ts`         | `redis-cache.adapter.ts`         |

---

## 7) Interface / Controller Layer Naming

| Item             | File Pattern               | Example                   |
| ---------------- | -------------------------- | ------------------------- |
| Controller       | `<resource>.controller.ts` | `users.controller.ts`     |
| Validator Schema | `<action>.schema.ts`       | `register-user.schema.ts` |

---

## 8) Commit Style (Conventional Commits)

```
feat: add register-user use case
fix: correct prisma rollback behavior
refactor: extract password-policy service
docs: update naming conventions
```

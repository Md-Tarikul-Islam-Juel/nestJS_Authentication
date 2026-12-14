---
name: nestjs-naming-conventions
description: Naming rules for files, folders, classes, variables, DI tokens, DB tables/columns and commits in this NestJS backend. Use when naming or renaming anything.
---

# Naming Conventions

## Global
| Thing | Convention | Example |
|---|---|---|
| Files & folders | kebab-case | `register-user.use-case.ts` |
| Classes, types, interfaces | PascalCase (no `I` prefix) | `UserRepositoryPort` |
| Functions, variables | camelCase | `hashPassword()` |
| Constants, DI tokens | SCREAMING_SNAKE_CASE | `USER_REPOSITORY_PORT = Symbol('UserRepositoryPort')` |
| Enums | PascalCase name, SCREAMING_SNAKE values | `Role.ADMIN` |
| Modules (bounded contexts) | plural noun folder | `modules/users/`, `modules/orders/` (`auth` is the exception) |
| Tests | mirror file + `.spec.ts` | `register-user.use-case.spec.ts` |

## File suffix per layer
| Layer | Suffix → class |
|---|---|
| domain | `.entity.ts` → `User` · `.vo.ts` → `Email` · `.enum.ts` · `.error.ts` → `UserNotFoundError` · `.port.ts` → `UserRepositoryPort` / `CachePort` |
| application | `.use-case.ts` → `RegisterUserUseCase` · `.service.ts` → `AuthService` · `.command.ts` → `RegisterUserCommand` · `.mapper.ts` → `UserMapper` · `.type.ts` (inputs/results) · `di-tokens.ts` |
| infrastructure | **always** `.adapter.ts`: `user.repository.adapter.ts` → `UserRepositoryAdapter`, `prisma.uow.adapter.ts` → `PrismaUnitOfWork`, `otp-cache.adapter.ts` → `OtpCacheAdapter`; ORM mapper exception: `user.prisma.mapper.ts` → `UserPrismaMapper` |
| interface | `.controller.ts` → `UsersController` · `.dto.ts` (in `dto/request|response/`) → `CreateUserDto`, `UserResponseDto` · `.swagger.ts` → `usersSwagger` · `.guard.ts` · `.interceptor.ts` · `.decorator.ts` · `.validator.ts` |

## Naming semantics
- Use case = `<Verb><Noun>UseCase` (`CreateOrderUseCase`, `GetUserByIdUseCase`). Command = same verb-noun + `Command`.
- Ports named by capability, not technology: `CachePort` not `RedisPort`. Adapters named by tech/purpose: `RedisCacheAdapter`.
- Booleans: `is/has/can/should` prefix (`isVerified`). Collections plural (`users`). Async functions are verbs (`findById`).
- Methods: `find*` may return null, `get*` throws when missing, `create/update/delete/upsert*` for writes.

## Database (Prisma)
- Models PascalCase singular (`User`); tables snake_case plural via `@@map("users")`.
- Fields camelCase in Prisma, snake_case columns via `@map("created_at")`.
- FKs `<entity>Id`; join tables `<a>_<b>` plural; indexes `@@index([...], map: "idx_<table>_<cols>")`; uniques `@@unique([...], map: "unq_<table>_<cols>")`. Full rules: `nestjs-database-standards`.

## REST
- Paths kebab-case plural nouns: `/v1/user-profiles/:id`; no verbs except actions (`POST /orders/:id/cancel`).
- Query params and JSON fields camelCase; sort/filter/search syntax per `nestjs-rest-api`.

## Commits (Conventional Commits)
`<type>(<scope>): <imperative summary>` — types: feat, fix, refactor, perf, test, docs, chore, build, ci. Example: `fix(auth): rotate refresh token atomically`.

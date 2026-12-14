---
name: nestjs-naming-conventions
description: Naming rules for files, classes, DI tokens, DB tables/columns/indexes, routes and commits. Use when naming or renaming anything.
---

# Naming

| Thing | Rule | Example |
|---|---|---|
| files, folders | kebab-case | `register-user.use-case.ts` |
| classes, types | PascalCase, no `I` prefix | `UserRepositoryPort` |
| vars, functions | camelCase | `hashPassword()` |
| constants, DI tokens | SCREAMING_SNAKE | `USER_REPOSITORY_PORT = Symbol('UserRepositoryPort')` |
| enums | PascalCase / SCREAMING values | `Role.ADMIN` |
| module folders | plural noun | `modules/orders/` |
| tests | `<file>.spec.ts` | `register-user.use-case.spec.ts` |

## Suffix → class
- domain: `.entity.ts` `User` · `.vo.ts` `Email` · `.enum.ts` · `.error.ts` `UserNotFoundError` · `.port.ts` `CachePort` / `.repository.port.ts` `UserRepositoryPort`
- application: `.use-case.ts` `CreateOrderUseCase` · `.service.ts` · `.command.ts` `CreateOrderCommand` · `.mapper.ts` · `-inputs.type.ts` / `-results.type.ts` · `di-tokens.ts`
- infrastructure: always `.adapter.ts` (`user.repository.adapter.ts` `UserRepositoryAdapter`, `prisma.uow.adapter.ts` `PrismaUnitOfWork`); exception `user.prisma.mapper.ts` `UserPrismaMapper`
- interface: `.controller.ts` `UsersController` · `dto/request/*.dto.ts` `CreateUserDto` · `dto/response/*.dto.ts` `UserResponseDto` · `.swagger.ts` `usersSwagger` · `.guard.ts` `.interceptor.ts` `.decorator.ts` `.validator.ts`

## Semantics
Use case/command = `<Verb><Noun>`. Ports by capability (`CachePort`), adapters by tech (`RedisCacheAdapter`). Booleans `is/has/can`. `find*` may return null, `get*` throws.

## DB / API / git
- Prisma model PascalCase singular, `@@map("snake_plural")`; fields camelCase `@map("snake_case")`; FK `<entity>Id`; indexes `map: "idx_<table>_<cols>"`, uniques `map: "unq_<table>_<cols>"`.
- Routes kebab-case plural (`/v1/user-profiles`); query/JSON camelCase.
- Commits: `<type>(<scope>): <imperative>` — feat fix refactor perf test docs chore build ci.

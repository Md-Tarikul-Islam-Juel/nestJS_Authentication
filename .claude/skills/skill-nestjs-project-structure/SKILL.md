---
name: nestjs-project-structure
description: Folder layout and file placement for this NestJS backend, plus the new-module template and checklist. Use when creating a module/feature/file or deciding where code belongs.
---

# Project Structure

## `src/`
```
main.ts  app.module.ts
config/    config.module.ts  *.config.ts  defaults.ts  tokens.ts  env/env.schema.ts
common/    auth/strategies  data-protection  decorators  enums  errors  filters  guards  interceptors
           observability/logger  pagination  persistence/uow  pipes  response  security  swagger/decorators
           utils  validators  version
modules/   _shared/constants.ts   <context>/ …
platform/  prisma  redis  jwt  queue  storage
health/
```

## Module template `modules/<context>/`
```
<context>.module.ts
domain/          entities/ value-objects/ enums/ errors/ ports/ types/
application/     di-tokens.ts commands/ use-cases/ services/ mappers/ types/   (+ index.ts each)
infrastructure/  prisma/<x>.repository.adapter.ts <x>.prisma.mapper.ts  uow/  <tech>/<purpose>.adapter.ts
interface/       controllers/ dto/request/ dto/response/ swagger/ [interceptors/ validators/ guards/]
```
Create a folder only when its first file exists.

## Placement
| Code | Goes to |
|---|---|
| rule on one entity | entity/VO method |
| rule across entities/ports | use case |
| reused by several use cases | application service |
| touches Prisma/Redis/HTTP/SDK | infrastructure adapter behind a port |
| cross-cutting, ≥2 modules | `common/` |
| technical client | `platform/` |
| shared routes/messages | `modules/_shared/constants.ts` |
| dev-only feature | `modules/dev/` (loaded when `NODE_ENV=development`) |

## New module checklist
ports + tokens → adapters → use cases → service → DTOs + swagger + controller → bind in module → import in `app.module.ts` → `npm run build` + boot.

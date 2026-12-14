---
name: nestjs-project-structure
description: Where every file goes in this NestJS backend and the exact folder template for a new module/feature. Use when creating a module, feature or file, or asking where code belongs.
---

# Project Structure

## Top level (`src/`)
```
main.ts · app.module.ts
config/        config.module.ts, defaults.ts, tokens.ts, *.config.ts, env/ (env.schema.ts)
common/        auth/strategies · data-protection · decorators · enums · errors (domain-error, error-codes, problem)
               filters · guards · interceptors · observability/logger · pagination · persistence/uow (port + di-tokens)
               pipes · response · security · swagger/decorators (ApiDoc) · utils · validators · version
modules/       _shared/constants.ts + one folder per bounded context
platform/      prisma · redis · jwt · queue · storage   (technical clients used only by adapters)
health/
```

## Module template (`modules/<context>/`)
```
<context>.module.ts                     # binds ports → adapters, registers controllers/use cases
domain/
  entities/<x>.entity.ts
  value-objects/<x>.vo.ts
  enums/<x>.enum.ts
  errors/<condition>.error.ts            # extends DomainError
  ports/<x>.repository.port.ts, <capability>.port.ts
  types/index.ts                         # optional pure types
application/
  di-tokens.ts                           # export const X_PORT = Symbol('XPort')
  commands/<verb-noun>.command.ts + index.ts
  use-cases/<verb-noun>.use-case.ts + index.ts
  services/<x>.service.ts + index.ts     # facade/orchestration used by controllers
  mappers/<x>.mapper.ts + index.ts
  types/<x>-inputs.type.ts, <x>-results.type.ts + index.ts
infrastructure/
  prisma/<x>.repository.adapter.ts, <x>.prisma.mapper.ts
  uow/prisma.uow.adapter.ts
  <tech>/<purpose>.adapter.ts            # cache/, email/, session/, oauth/, storage/ …
interface/
  controllers/<x>.controller.ts + index.ts
  dto/request/*.dto.ts, dto/response/*.dto.ts (+ index.ts each)
  swagger/<x>.swagger.ts + index.ts      # ApiDoc option objects
  interceptors/ · validators/ · guards/  # module-specific only (+ index.ts)
```

## Placement rules
- Business rule on one entity → entity/VO method. Across entities/ports → use case. Shared by several use cases → application service.
- Anything touching Prisma/Redis/HTTP clients/SDKs → infrastructure adapter behind a domain port.
- Reusable by ≥2 modules and not business-specific → `common/` (cross-cutting) or `platform/` (technical client).
- Module-specific constants → module; shared routes/messages → `modules/_shared/constants.ts`.
- Dev-only features → `modules/dev/`, loaded only when `NODE_ENV=development`.
- No empty placeholder folders; create a folder when its first file exists.

## New module checklist
1. Folders above (only what's needed) → 2. ports + tokens → 3. adapters → 4. use cases → 5. DTOs + controller + swagger → 6. bind in `<context>.module.ts` → 7. import module in `app.module.ts` → 8. `npm run build` + boot to verify DI.

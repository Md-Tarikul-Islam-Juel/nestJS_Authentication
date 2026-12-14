---
name: nestjs-project-structure
description: Folder layout and file placement for this NestJS backend, plus the new-module template and checklist. Use when creating a module/feature/file or deciding where code belongs.
---

# Project Structure

## `src/`
```
src/
├─ main.ts                                       # Bootstrap (security middleware, versioning, Swagger)
├─ app.module.ts                                 # Root module (global guards/interceptors)
├─ app-http.module.ts                            # HTTP feature modules
│
├─ config/                                       # Typed configuration
│  ├─ config.module.ts                           # isGlobal
│  ├─ auth.config.ts · queue.config.ts · defaults.ts · tokens.ts
│  └─ env/env.schema.ts                          # Joi validation of environment variables
│
├─ common/                                       # Cross-cutting, reusable by ANY module (no business logic)
│  ├─ data-protection/                           # PII masking
│  ├─ decorators/
│  ├─ errors/                                    # DomainError base, error codes, RFC 7807 problem
│  ├─ filters/problem-details.filter.ts          # The single global HTTP error filter
│  ├─ guards/                                    # CSRF, DDoS, geolocation, IP control, throttler proxy
│  ├─ interceptors/                              # Logging, version deprecation
│  ├─ observability/
│  │  ├─ logger/                                 # @Global LoggerModule binds LOGGER_PORT
│  │  │  ├─ logger.port.ts · di-tokens.ts        # LoggerPort + LOGGER_PORT (use these in app code)
│  │  │  ├─ logger.adapter.ts                    # LoggerPort → LoggerService
│  │  │  └─ logger.service.ts · logger.module.ts # Winston
│  │  └─ x-request-id.middleware.ts
│  ├─ persistence/uow/                           # Unit of Work port + UNIT_OF_WORK_PORT
│  ├─ pipes/                                     # Global validation pipe
│  ├─ security/                                  # Helmet, CORS, rate limiting, Redis throttler storage, SSRF
│  ├─ swagger/decorators/                        # ApiDoc() — composes OpenAPI decorators
│  └─ version/                                   # API version constants & versioning config
│
├─ modules/                                      # One folder per bounded context
│  ├─ _shared/constants.ts                       # Routes & messages shared by modules
│  │
│  ├─ auth/                                      # Bounded context: Authentication
│  │  ├─ index.ts                                # PUBLIC API — the ONLY import path for other modules
│  │  ├─ auth.module.ts                          # Binds ports→adapters; exports = public providers
│  │  │
│  │  ├─ domain/                                 # PURE TypeScript — no NestJS, no Prisma
│  │  │  ├─ entities/user.entity.ts
│  │  │  ├─ value-objects/                       # email.vo.ts, password.vo.ts
│  │  │  ├─ enums/login-source.enum.ts
│  │  │  ├─ errors/*.error.ts                    # extend DomainError
│  │  │  ├─ services/password.policy.ts          # Pure rules (+ .spec.ts), rules passed in
│  │  │  └─ ports/*.port.ts                      # user.repository (+TransactionHandle), email.service,
│  │  │                                          # otp-cache, activity-cache, otp-generator, password-hasher,
│  │  │                                          # jwt-service, jti-allowlist, jti-generator,
│  │  │                                          # user-session-index, dev-otp-viewer
│  │  │
│  │  ├─ application/                            # Orchestration — depends only on ports
│  │  │  ├─ di-tokens.ts                         # Symbol token per port (re-exports LOGGER_PORT)
│  │  │  ├─ commands/*.command.ts                # built via fromInput()
│  │  │  ├─ use-cases/*.use-case.ts              # one per business action; inject ports directly
│  │  │  ├─ services/                             # auth (facade), common-auth, user, otp, logout,
│  │  │  │                                       # last-activity-track
│  │  │  ├─ mappers/user.mapper.ts
│  │  │  └─ types/                               # auth-inputs, auth-results, auth.types,
│  │  │                                          # auth-user.type.ts (PUBLIC)
│  │  │
│  │  ├─ infrastructure/                         # Adapters — every file is *.adapter.ts
│  │  │  ├─ prisma/                              # user.repository.adapter.ts, user.prisma.mapper.ts
│  │  │  ├─ uow/prisma.uow.adapter.ts
│  │  │  ├─ cache/                               # otp-cache, activity-cache, dev-otp-viewer (Redis)
│  │  │  ├─ session/                             # jti-allowlist (+ .spec.ts), jti-generator,
│  │  │  │                                       # user-session-index (Redis logic lives HERE)
│  │  │  ├─ email/                               # email.service, otp-email-dev, otp-email-production
│  │  │  ├─ jwt/jwt.adapter.ts
│  │  │  ├─ oauth/                               # google.adapter.ts, facebook.adapter.ts (Passport)
│  │  │  ├─ otp/otp-generator.adapter.ts
│  │  │  └─ password/password-hasher.adapter.ts
│  │  │
│  │  └─ interface/                              # Presentation — HTTP only
│  │     ├─ controllers/                         # auth.controller.ts, csrf.controller.ts
│  │     ├─ guards/                              # access-token.guard.ts (PUBLIC), refresh-token.guard.ts
│  │     ├─ decorators/current-user.decorator.ts # @CurrentUser() → AuthUser (PUBLIC)
│  │     ├─ dto/
│  │     │  ├─ auth-base.dto.ts
│  │     │  ├─ request/<action>.request.dto.ts   # one file per endpoint (sign-in, sign-up, …)
│  │     │  └─ response/auth-response.dto.ts
│  │     ├─ swagger/                             # auth.swagger.ts, csrf.swagger.ts (ApiDoc options)
│  │     ├─ interceptors/track-last-activity.interceptor.ts
│  │     └─ validators/                          # password.validator.ts → domain PasswordPolicy
│  │
│  ├─ health/                                    # /health, /health/ready, /health/live
│  └─ dev/                                       # Development-only OTP viewer (NODE_ENV=development)
│
└─ platform/                                     # Technical clients only — no business logic
   ├─ prisma/                                    # PrismaService (Prisma 7 + @prisma/adapter-pg)
   ├─ redis/                                     # RedisService only
   ├─ jwt/                                       # JWT/JWE service, JTI provider
   └─ queue/                                     # BullMQ email queue

test/                                            # e2e: *.e2e-spec.ts (jest-e2e.json)
src/**/*.spec.ts                                 # unit tests, co-located
```

## Module template `modules/<context>/`
```
index.ts (public API)  <context>.module.ts
domain/          entities/ value-objects/ enums/ errors/ services/ ports/ types/
application/     di-tokens.ts commands/ use-cases/ services/ mappers/ types/   (+ index.ts each)
infrastructure/  prisma/<x>.repository.adapter.ts <x>.prisma.mapper.ts  uow/  <tech>/<purpose>.adapter.ts
interface/       controllers/ dto/request/ dto/response/ swagger/ [guards/ decorators/ interceptors/ validators/]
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
| pure business rule (no I/O) | `domain/services/*.policy.ts` |
| something another module needs | export it from `modules/<context>/index.ts` |

## Cross-module use
- Import another module ONLY via its `index.ts` (`modules/auth`) — never its `domain/`, `application/`, `infrastructure/`.
- Protect routes: import `AuthModule`, then `@UseGuards(AccessTokenGuard)` + `@CurrentUser() user: AuthUser`.
- Need another module's data → define a port in YOUR domain; its adapter calls the other module's exported service.
- Used by ≥2 modules and not business-specific → move to `common/` (e.g. `LOGGER_PORT`).
- Never import a feature module from `common/` or `platform/`; no feature-module cycles.

## New module checklist
ports + tokens → adapters → use cases → service → DTOs + swagger + controller → bind in module → `index.ts` public API → import in `app-http.module.ts` → co-located `*.spec.ts` → `npm test` + `npm run build` + boot.

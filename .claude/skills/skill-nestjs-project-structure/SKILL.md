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
├─ app-graphql.module.ts                         # GraphQL wiring (currently disabled)
│
├─ config/                                       # Typed configuration
│  ├─ config.module.ts
│  ├─ auth.config.ts
│  ├─ defaults.ts
│  ├─ queue.config.ts
│  ├─ tokens.ts
│  └─ env/
│     └─ env.schema.ts                           # Joi validation of environment variables
│
├─ common/                                       # Cross-cutting concerns (no business logic)
│  ├─ auth/strategies/                           # Passport access/refresh token strategies
│  ├─ data-protection/                           # PII masking
│  ├─ decorators/
│  ├─ errors/                                    # DomainError base, error codes, RFC 7807 problem
│  ├─ filters/                                   # problem-details (HTTP) & GraphQL exception filters
│  ├─ guards/                                    # CSRF, DDoS, geolocation, IP control, throttler proxy
│  ├─ interceptors/                              # Logging, version deprecation
│  ├─ observability/
│  │  ├─ logger/                                 # logger.module.ts, logger.service.ts (Winston)
│  │  └─ x-request-id.middleware.ts
│  ├─ pagination/
│  ├─ persistence/uow/                           # Unit of Work port + DI token
│  ├─ pipes/                                     # Global validation pipe
│  ├─ security/                                  # Helmet, CORS, rate limiting, Redis throttler storage, SSRF
│  ├─ swagger/decorators/                        # ApiDoc() — composes OpenAPI decorators
│  └─ version/                                   # API version constants & versioning config
│
├─ modules/
│  ├─ _shared/constants.ts                       # Routes & messages shared by modules
│  │
│  ├─ auth/                                      # Bounded context: Authentication
│  │  ├─ auth.module.ts                          # Binds every port to its adapter
│  │  │
│  │  ├─ domain/                                 # PURE TypeScript — no NestJS, no Prisma
│  │  │  ├─ entities/user.entity.ts
│  │  │  ├─ value-objects/                       # email.vo.ts, password.vo.ts
│  │  │  ├─ enums/login-source.enum.ts
│  │  │  ├─ errors/                              # *.error.ts (extend DomainError)
│  │  │  └─ ports/                               # Interfaces implemented by infrastructure
│  │  │     ├─ user.repository.port.ts           # + TransactionHandle (opaque tx type)
│  │  │     ├─ email.service.port.ts
│  │  │     ├─ otp-cache.port.ts
│  │  │     ├─ activity-cache.port.ts
│  │  │     ├─ cache.port.ts                     # Generic key-value store (Redis)
│  │  │     ├─ dev-otp-viewer.port.ts
│  │  │     ├─ jti-allowlist.port.ts             # Refresh-token rotation/revocation
│  │  │     ├─ jti-generator.port.ts
│  │  │     ├─ user-session-index.port.ts
│  │  │     ├─ jwt-service.port.ts
│  │  │     ├─ logger.port.ts
│  │  │     ├─ otp-generator.port.ts
│  │  │     └─ password-hasher.port.ts
│  │  │
│  │  ├─ application/                            # Orchestration — depends only on domain ports
│  │  │  ├─ di-tokens.ts                         # Symbol tokens for every port
│  │  │  ├─ commands/                            # *.command.ts (built via fromInput())
│  │  │  ├─ use-cases/                           # *.use-case.ts (one per business action)
│  │  │  ├─ services/                            # *.service.ts (AuthService facade + helpers)
│  │  │  ├─ mappers/user.mapper.ts
│  │  │  └─ types/
│  │  │     ├─ auth-inputs.type.ts               # Inputs accepted by commands/services
│  │  │     ├─ auth-results.type.ts              # Results returned by use cases
│  │  │     └─ auth.types.ts
│  │  │
│  │  ├─ infrastructure/                         # Adapters — every file is *.adapter.ts
│  │  │  ├─ prisma/                              # user.repository.adapter.ts, user.prisma.mapper.ts
│  │  │  ├─ uow/prisma.uow.adapter.ts
│  │  │  ├─ cache/                               # otp-cache, activity-cache, redis-cache, dev-otp-viewer
│  │  │  ├─ session/                             # jti-allowlist, jti-generator, user-session-index
│  │  │  ├─ email/                               # email.service, otp-email-dev, otp-email-production
│  │  │  ├─ jwt/jwt.adapter.ts
│  │  │  ├─ oauth/                               # google.adapter.ts, facebook.adapter.ts (Passport)
│  │  │  ├─ observability/logger.adapter.ts
│  │  │  ├─ otp/otp-generator.adapter.ts
│  │  │  └─ password/password-hasher.adapter.ts
│  │  │
│  │  └─ interface/                              # Presentation — HTTP only
│  │     ├─ controllers/                         # auth.controller.ts, csrf.controller.ts
│  │     ├─ dto/
│  │     │  ├─ auth-base.dto.ts
│  │     │  ├─ request/auth-request.dto.ts       # class-validator DTOs
│  │     │  └─ response/auth-response.dto.ts
│  │     ├─ swagger/                             # auth.swagger.ts, csrf.swagger.ts (ApiDoc options)
│  │     ├─ interceptors/track-last-activity.interceptor.ts
│  │     └─ validators/                          # password.decorator.ts, password.validator.ts
│  │
│  └─ dev/                                       # Development-only OTP viewer (NODE_ENV=development)
│
├─ health/                                       # /health, /health/ready, /health/live
│
└─ platform/                                     # Technical building blocks used by adapters
   ├─ prisma/                                    # PrismaService (Prisma 7 + @prisma/adapter-pg)
   ├─ redis/                                     # RedisService, JTI allowlist, session index
   ├─ jwt/                                       # JWT/JWE service, JTI provider
   └─ queue/                                     # BullMQ email queue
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

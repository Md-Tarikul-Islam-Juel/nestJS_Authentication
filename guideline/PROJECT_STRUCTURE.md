# Project Structure

## Clean Architecture Principles

This project follows **Clean Architecture** with strict layer separation:

### Dependency Rule

- **Application Layer** depends on **Domain Layer** (ports/interfaces)
- **Infrastructure Layer** implements **Domain Layer** ports (adapters)
- **Domain Layer** has NO dependencies on other layers (pure business logic)
- **Interface Layer** depends on **Application Layer** (use-cases only)

### Ports & Adapters Pattern

All infrastructure dependencies are abstracted through **Ports** (interfaces) in the domain layer:

- **Ports** (`domain/ports/*.port.ts`) - Define contracts in domain layer
- **Adapters** (`infrastructure/*/`) - Implement ports in infrastructure layer
- **DI Tokens** (`application/di-tokens.ts`) - Bind ports to adapters via dependency injection

### Example: Auth Module Ports & Adapters

| Port (Domain)          | Adapter (Infrastructure)  | Purpose                                 |
| ---------------------- | ------------------------- | --------------------------------------- |
| `UserRepositoryPort`   | `UserRepositoryAdapter`   | User persistence (Prisma)               |
| `UnitOfWorkPort`       | `PrismaUnitOfWork`        | Transaction management                  |
| `EmailServicePort`     | `EmailServiceMockAdapter` / `EmailServiceProductionAdapter` | OTP email (dev viewer / queue) |
| `OtpCachePort`         | `OtpCacheAdapter`         | OTP caching (Redis)                     |
| `ActivityCachePort`    | `ActivityCacheAdapter`    | Activity tracking (Redis)               |
| `CachePort`            | `RedisCacheAdapter`       | Generic key-value store (Redis)         |
| `DevOtpViewerPort`     | `DevOtpViewerAdapter`     | Development OTP viewer                  |
| `JtiAllowlistPort`     | `JtiAllowlistAdapter`     | Refresh-token rotation / revocation     |
| `JtiGeneratorPort`     | `JtiGeneratorAdapter`     | Token / session ID generation           |
| `UserSessionIndexPort` | `UserSessionIndexAdapter` | Active sessions per user                |
| `JwtServicePort`       | `JwtServiceAdapter`       | JWT/JWE token generation                |
| `LoggerPort`           | `LoggerAdapter`           | Application logging                     |
| `PasswordHasherPort`   | `PasswordHasherAdapter`   | Password hashing                        |
| `OtpGeneratorPort`     | `OtpGeneratorAdapter`     | OTP generation                          |

### Allowed Dependencies

✅ **Application Layer** can depend on:

- Domain ports/interfaces
- Domain entities, value objects, errors, enums

❌ **Application Layer** MUST NOT depend on:

- Infrastructure implementations directly
- Platform services directly (use ports instead)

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

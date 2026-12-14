---
name: project_structure
description: Clean Architecture files folders structure.
---

# Project Files Folders Structure

```
📁 apps/api/src/
├─ 📁 config/
│  ├─ 📄 config.module.ts
│  ├─ 📄 defaults.ts
│  ├─ 📁 env/
│  │  ├─ 📄 env.config.ts
│  │  ├─ 📄 env.schema.ts
│  │  └─ 📄 env.ts
│  ├─ 📄 queue.config.ts
│  ├─ 📄 storage.config.ts
│  └─ 📄 tokens.ts

├─ 📁 common/
│  ├─ 📁 auth/
│  │  └─ 📁 strategies/
│  │     ├─ 📄 access-token.strategy.ts
│  │     └─ 📄 refresh-token.strategy.ts
│  ├─ 📁 data-protection/
│  │  └─ 📄 pii-masker.service.ts
│  ├─ 📁 decorators/
│  ├─ 📁 enums/
│  ├─ 📁 errors/
│  │  ├─ 📄 domain-error.ts
│  │  ├─ 📄 error-codes.ts
│  │  └─ 📄 problem.ts
│  ├─ 📁 guards/
│  │  ├─ 📄 csrf.guard.ts
│  │  ├─ 📄 ddos-protection.guard.ts
│  │  ├─ 📄 geolocation.guard.ts
│  │  ├─ 📄 ip-control.guard.ts
│  │  └─ 📄 throttler-proxy.guard.ts
│  ├─ 📁 interceptors/
│  │  ├─ 📄 bigint-serializer.interceptor.ts
│  │  └─ 📄 logging.interceptor.ts
│  ├─ 📁 observability/
│  │  ├─ 📁 logger/
│  │  │  ├─ 📄 logger.module.ts
│  │  │  └─ 📄 logger.service.ts
│  │  └─ 📄 x-request-id.middleware.ts
│  ├─ 📁 pagination/
│  │  ├─ 📁 dto/
│  │  │  └─ 📄 pagination.dto.ts
│  │  └─ 📄 pagination.ts
│  ├─ 📁 persistence/
│  │  └─ 📁 uow/
│  │     ├─ 📄 di-tokens.ts
│  │     └─ 📄 uow.port.ts
│  ├─ 📁 filters/
│  │  └─ 📄 global-exception.filter.ts
│  ├─ 📁 pipes/
│  │  └─ 📄 global-api-request-sanitizer.pipe.ts
│  ├─ 📁 response/
│  │  ├─ 📄 index.ts
│  │  ├─ 📁 interceptors/
│  │  │  └─ 📄 api-response.interceptor.ts
│  │  ├─ 📄 response.helper.ts
│  │  ├─ 📄 response.schema.ts
│  │  └─ 📄 response.types.ts
│  ├─ 📁 security/
│  │  ├─ 📄 cors.ts
│  │  ├─ 📄 geolocation.ts
│  │  ├─ 📄 helmet.ts
│  │  ├─ 📄 ip-control.ts
│  │  ├─ 📄 rate-limiter.ts
│  │  ├─ 📄 security.module.ts
│  │  └─ 📄 ssrf-protection.ts
│  ├─ 📁 swagger/
│  │  └─ 📁 decorators/
│  │     ├─ 📄 api-doc.decorator.ts
│  │     └─ 📄 index.ts
│  ├─ 📁 utils/
│  │  ├─ 📄 data-sanitization.util.ts
│  │  ├─ 📄 slug.util.ts
│  │  └─ 📄 snowflake.util.ts
│  └─ 📁 version/
│     └─ 📄 version.constants.ts

├─ 📁 modules/
│
│  ├─ 📁 _shared/
│  │  └─ 📄 constants.ts
│
│  ├─ 📁 auth/
│  │  ├─ 📁 application/
│  │  │  ├─ 📁 commands/
│  │  │  │  ├─ 📄 anomaly-detection.command.ts
│  │  │  │  ├─ 📄 change-password.command.ts
│  │  │  │  ├─ 📄 forget-password.command.ts
│  │  │  │  ├─ 📄 logout-from-all-devices.command.ts
│  │  │  │  ├─ 📄 oauth-sign-in.command.ts
│  │  │  │  ├─ 📄 password.command.ts
│  │  │  │  ├─ 📄 refresh-token.command.ts
│  │  │  │  ├─ 📄 register-user.command.ts
│  │  │  │  ├─ 📄 resend-otp.command.ts
│  │  │  │  ├─ 📄 sign-in.command.ts
│  │  │  │  ├─ 📄 token-rotation.command.ts
│  │  │  │  ├─ 📄 update-last-activity.command.ts
│  │  │  │  ├─ 📄 user.command.ts
│  │  │  │  └─ 📄 verify-otp.command.ts
│  │  │  ├─ 📁 mappers/
│  │  │  │  └─ 📄 user.mapper.ts
│  │  │  ├─ 📁 services/
│  │  │  │  ├─ 📄 anomaly-detection.service.ts
│  │  │  │  ├─ 📄 auth.service.ts
│  │  │  │  ├─ 📄 last-activity-track.service.ts
│  │  │  │  ├─ 📄 logout.service.ts
│  │  │  │  ├─ 📄 otp.service.ts
│  │  │  │  ├─ 📄 password.service.ts
│  │  │  │  ├─ 📄 token-rotation.service.ts
│  │  │  │  └─ 📄 user.service.ts
│  │  │  ├─ 📁 use-cases/
│  │  │  │  ├─ 📄 analyze-login-attempt.use-case.ts
│  │  │  │  ├─ 📄 batch-update-last-activity.use-case.ts
│  │  │  │  ├─ 📄 change-password.use-case.ts
│  │  │  │  ├─ 📄 create-user.use-case.ts
│  │  │  │  ├─ 📄 delete-otp.use-case.ts
│  │  │  │  ├─ 📄 find-user-by-email.use-case.ts
│  │  │  │  ├─ 📄 find-user-by-id.use-case.ts
│  │  │  │  ├─ 📄 forget-password.use-case.ts
│  │  │  │  ├─ 📄 ip-management.use-case.ts
│  │  │  │  ├─ 📄 logout-from-all-devices.use-case.ts
│  │  │  │  ├─ 📄 oauth-sign-in.use-case.ts
│  │  │  │  ├─ 📄 password-hashing.use-case.ts
│  │  │  │  ├─ 📄 refresh-token.use-case.ts
│  │  │  │  ├─ 📄 register-user.use-case.ts
│  │  │  │  ├─ 📄 resend-otp.use-case.ts
│  │  │  │  ├─ 📄 rotate-token.use-case.ts
│  │  │  │  ├─ 📄 sign-in.use-case.ts
│  │  │  │  ├─ 📄 store-otp.use-case.ts
│  │  │  │  ├─ 📄 token-config.factory.ts
│  │  │  │  ├─ 📄 update-last-activity-in-db.use-case.ts
│  │  │  │  ├─ 📄 update-last-activity-to-redis.use-case.ts
│  │  │  │  ├─ 📄 update-user.use-case.ts
│  │  │  │  ├─ 📄 update-verification.use-case.ts
│  │  │  │  ├─ 📄 user-auth.use-case.ts
│  │  │  │  ├─ 📄 validate-password.use-case.ts
│  │  │  │  ├─ 📄 verify-otp-core.use-case.ts
│  │  │  │  ├─ 📄 verify-otp-only.use-case.ts
│  │  │  │  └─ 📄 verify-otp.use-case.ts
│  │  │  └─ 📄 di-tokens.ts
│  │  ├─ 📁 domain/
│  │  │  ├─ 📁 entities/
│  │  │  │  └─ 📄 user.entity.ts
│  │  │  ├─ 📁 enums/
│  │  │  │  └─ 📄 login-source.enum.ts
│  │  │  ├─ 📁 errors/
│  │  │  │  ├─ 📄 account-locked.error.ts
│  │  │  │  ├─ 📄 cache-error.error.ts
│  │  │  │  ├─ 📄 email-already-exists.error.ts
│  │  │  │  ├─ 📄 email-service-error.error.ts
│  │  │  │  ├─ 📄 invalid-credentials.error.ts
│  │  │  │  ├─ 📄 invalid-otp.error.ts
│  │  │  │  ├─ 📄 user-not-found.error.ts
│  │  │  │  └─ 📄 user-not-verified.error.ts
│  │  │  ├─ 📁 ports/
│  │  │  │  ├─ 📄 cache.port.ts
│  │  │  │  ├─ 📄 dev-otp-viewer.port.ts
│  │  │  │  ├─ 📄 email.service.port.ts
│  │  │  │  ├─ 📄 jwt-service.port.ts
│  │  │  │  ├─ 📄 logger.port.ts
│  │  │  │  ├─ 📄 otp-generator.port.ts
│  │  │  │  ├─ 📄 password-hasher.port.ts
│  │  │  │  └─ 📄 user.repository.port.ts
│  │  │  ├─ 📁 types/
│  │  │  │  └─ 📄 index.ts
│  │  │  └─ 📁 value-objects/
│  │  │     ├─ 📄 email.vo.ts
│  │  │     └─ 📄 password.vo.ts
│  │  ├─ 📁 infrastructure/
│  │  │  ├─ 📁 cache/
│  │  │  │  ├─ 📄 activity-cache.adapter.ts
│  │  │  │  ├─ 📄 dev-otp-viewer.adapter.ts
│  │  │  │  ├─ 📄 otp-cache.adapter.ts
│  │  │  │  └─ 📄 redis-cache.adapter.ts
│  │  │  ├─ 📁 email/
│  │  │  │  ├─ 📄 email.service.adapter.ts
│  │  │  │  ├─ 📄 otp-email-dev.adapter.ts
│  │  │  │  └─ 📄 otp-email-production.adapter.ts
│  │  │  ├─ 📁 jwt/
│  │  │  │  └─ 📄 jwt.adapter.ts
│  │  │  ├─ 📁 oauth/
│  │  │  │  ├─ 📄 facebook.adapter.ts
│  │  │  │  └─ 📄 google.adapter.ts
│  │  │  ├─ 📁 observability/
│  │  │  │  └─ 📄 logger.adapter.ts
│  │  │  ├─ 📁 otp/
│  │  │  │  └─ 📄 otp-generator.adapter.ts
│  │  │  ├─ 📁 password/
│  │  │  │  └─ 📄 password-hasher.adapter.ts
│  │  │  ├─ 📁 prisma/
│  │  │  │  ├─ 📄 user.prisma.mapper.ts
│  │  │  │  └─ 📄 user.prisma.repository.ts
│  │  │  └─ 📁 uow/
│  │  │     └─ 📄 prisma.uow.ts
│  │  ├─ 📁 interface/
│  │  │  ├─ 📁 controllers/
│  │  │  │  ├─ 📄 auth.controller.ts
│  │  │  │  ├─ 📄 csrf.controller.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  ├─ 📁 dto/
│  │  │  │  ├─ 📁 request/
│  │  │  │  │  ├─ 📄 auth-request.dto.ts
│  │  │  │  │  └─ 📄 index.ts
│  │  │  │  ├─ 📁 response/
│  │  │  │  │  ├─ 📄 auth-response.dto.ts
│  │  │  │  │  └─ 📄 index.ts
│  │  │  │  ├─ 📄 auth-base.dto.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  ├─ 📁 interceptors/
│  │  │  │  ├─ 📄 index.ts
│  │  │  │  └─ 📄 track-last-activity.interceptor.ts
│  │  │  ├─ 📁 swagger/
│  │  │  │  ├─ 📄 auth.swagger.ts
│  │  │  │  ├─ 📄 csrf.swagger.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  └─ 📁 validators/
│  │  │     ├─ 📄 index.ts
│  │  │     ├─ 📄 password.decorator.ts
│  │  │     └─ 📄 password.validator.ts
│  │  └─ 📄 auth.module.ts
│ 
├─ 📁 health/
└─ 📁 platform/
   ├─ 📁 prisma/
   ├─ 📁 jwt/
   ├─ 📁 redis/
   ├─ 📁 queue/
   └─ 📁 storage/

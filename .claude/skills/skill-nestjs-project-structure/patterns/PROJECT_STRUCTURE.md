---
name: project_structure
description: Clean Architecture files folders structure.
---

# Project Files Folders Structure

Snapshot of the real `src/` tree (`.ts` files only), last synced 2026-12-17.

```
📁 src/
├─ 📁 common/
│  ├─ 📁 data-protection/
│  │  └─ 📄 pii-masker.service.ts
│  ├─ 📁 decorators/
│  │  └─ 📄 validate-url.decorator.ts
│  ├─ 📁 errors/
│  │  ├─ 📄 domain-error.ts
│  │  ├─ 📄 error-codes.ts
│  │  ├─ 📄 invalid-id.error.ts
│  │  └─ 📄 problem.ts
│  ├─ 📁 events/
│  │  ├─ 📄 di-tokens.ts
│  │  ├─ 📄 domain-event-bus.ts
│  │  ├─ 📄 domain-event.ts
│  │  ├─ 📄 index.ts
│  │  └─ 📄 outbox.port.ts
│  ├─ 📁 filters/
│  │  └─ 📄 global-exception.filter.ts
│  ├─ 📁 guards/
│  │  ├─ 📄 csrf.guard.ts
│  │  ├─ 📄 ddos-protection.guard.ts
│  │  ├─ 📄 geolocation.guard.ts
│  │  ├─ 📄 ip-control.guard.ts
│  │  └─ 📄 throttler-proxy.guard.ts
│  ├─ 📁 interceptors/
│  │  ├─ 📄 logging.interceptor.ts
│  │  └─ 📄 version-deprecation.interceptor.ts
│  ├─ 📁 observability/
│  │  ├─ 📁 logger/
│  │  │  ├─ 📄 di-tokens.ts
│  │  │  ├─ 📄 logger.adapter.ts
│  │  │  ├─ 📄 logger.module.ts
│  │  │  ├─ 📄 logger.port.ts
│  │  │  └─ 📄 logger.service.ts
│  │  └─ 📄 x-request-id.middleware.ts
│  ├─ 📁 persistence/
│  │  └─ 📁 uow/
│  │     ├─ 📄 di-tokens.ts
│  │     └─ 📄 uow.port.ts
│  ├─ 📁 pipes/
│  │  ├─ 📄 parse-snowflake-id.pipe.ts
│  │  └─ 📄 validation.pipe.ts
│  ├─ 📁 security/
│  │  ├─ 📄 client-ip.util.ts
│  │  ├─ 📄 cors.ts
│  │  ├─ 📄 geolocation.service.ts
│  │  ├─ 📄 helmet.ts
│  │  ├─ 📄 ip-control.service.ts
│  │  ├─ 📄 rate-limiter.ts
│  │  ├─ 📄 redis-throttler.storage.ts
│  │  ├─ 📄 security.module.ts
│  │  └─ 📄 ssrf-protection.service.ts
│  ├─ 📁 swagger/
│  │  ├─ 📁 decorators/
│  │  │  ├─ 📄 api-doc.decorator.ts
│  │  │  └─ 📄 index.ts
│  │  └─ 📄 problem-details.dto.ts
│  ├─ 📁 time/
│  │  ├─ 📄 clock.module.ts
│  │  ├─ 📄 clock.port.ts
│  │  ├─ 📄 di-tokens.ts
│  │  ├─ 📄 index.ts
│  │  └─ 📄 system-clock.adapter.ts
│  ├─ 📁 utils/
│  │  ├─ 📄 duration.ts
│  │  ├─ 📄 snowflake.util.ts
│  │  └─ 📄 with-timeout.ts
│  └─ 📁 version/
│     ├─ 📄 version.constants.ts
│     └─ 📄 versioning.config.ts
├─ 📁 config/
│  ├─ 📁 env/
│  │  └─ 📄 env.schema.ts
│  ├─ 📄 auth.config.ts
│  ├─ 📄 config.module.ts
│  ├─ 📄 defaults.ts
│  ├─ 📄 queue.config.ts
│  └─ 📄 tokens.ts
├─ 📁 modules/
│  ├─ 📁 _shared/
│  │  └─ 📄 constants.ts
│  ├─ 📁 auth/
│  │  ├─ 📁 application/
│  │  │  ├─ 📁 commands/
│  │  │  │  ├─ 📄 change-password.command.ts
│  │  │  │  ├─ 📄 forget-password.command.ts
│  │  │  │  ├─ 📄 index.ts
│  │  │  │  ├─ 📄 logout-all-devices.command.ts
│  │  │  │  ├─ 📄 oauth-sign-in.command.ts
│  │  │  │  ├─ 📄 record-user-activity.command.ts
│  │  │  │  ├─ 📄 refresh-token.command.ts
│  │  │  │  ├─ 📄 register-user.command.ts
│  │  │  │  ├─ 📄 resend-otp.command.ts
│  │  │  │  ├─ 📄 reset-password.command.ts
│  │  │  │  ├─ 📄 sign-in.command.ts
│  │  │  │  └─ 📄 verify-otp.command.ts
│  │  │  ├─ 📁 event-handlers/
│  │  │  │  └─ 📄 auth-audit.handler.ts
│  │  │  ├─ 📁 mappers/
│  │  │  │  ├─ 📄 index.ts
│  │  │  │  └─ 📄 user.mapper.ts
│  │  │  ├─ 📁 services/
│  │  │  │  ├─ 📄 auth.service.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  ├─ 📁 types/
│  │  │  │  ├─ 📄 auth-inputs.type.ts
│  │  │  │  ├─ 📄 auth-results.type.ts
│  │  │  │  ├─ 📄 auth-user.type.ts
│  │  │  │  ├─ 📄 auth-views.type.ts
│  │  │  │  ├─ 📄 auth.types.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  ├─ 📁 use-cases/
│  │  │  │  ├─ 📄 change-password.usecase.ts
│  │  │  │  ├─ 📄 flush-user-activity.usecase.ts
│  │  │  │  ├─ 📄 forget-password.usecase.ts
│  │  │  │  ├─ 📄 index.ts
│  │  │  │  ├─ 📄 logout-all-devices.usecase.ts
│  │  │  │  ├─ 📄 oauth-sign-in.usecase.ts
│  │  │  │  ├─ 📄 record-user-activity.usecase.ts
│  │  │  │  ├─ 📄 refresh-token.usecase.ts
│  │  │  │  ├─ 📄 register-user.usecase.ts
│  │  │  │  ├─ 📄 resend-otp.usecase.ts
│  │  │  │  ├─ 📄 reset-password.usecase.ts
│  │  │  │  ├─ 📄 sign-in.usecase.ts
│  │  │  │  └─ 📄 verify-otp.usecase.ts
│  │  │  ├─ 📄 di-tokens.ts
│  │  │  └─ 📄 index.ts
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
│  │  │  │  ├─ 📄 invalid-token.error.ts
│  │  │  │  ├─ 📄 user-already-verified.error.ts
│  │  │  │  ├─ 📄 user-not-found.error.ts
│  │  │  │  └─ 📄 user-not-verified.error.ts
│  │  │  ├─ 📁 events/
│  │  │  │  ├─ 📄 auth.events.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  ├─ 📁 ports/
│  │  │  │  ├─ 📄 dev-otp-viewer.port.ts
│  │  │  │  ├─ 📄 email.service.port.ts
│  │  │  │  ├─ 📄 jti-allowlist.port.ts
│  │  │  │  ├─ 📄 jti-generator.port.ts
│  │  │  │  ├─ 📄 jwt-service.port.ts
│  │  │  │  ├─ 📄 otp-cache.port.ts
│  │  │  │  ├─ 📄 otp-generator.port.ts
│  │  │  │  ├─ 📄 otp.port.ts
│  │  │  │  ├─ 📄 password-hasher.port.ts
│  │  │  │  ├─ 📄 session-tokens.port.ts
│  │  │  │  ├─ 📄 user-activity.port.ts
│  │  │  │  ├─ 📄 user-session-index.port.ts
│  │  │  │  └─ 📄 user.repository.port.ts
│  │  │  ├─ 📁 services/
│  │  │  │  ├─ 📄 index.ts
│  │  │  │  ├─ 📄 otp-lockout.policy.ts
│  │  │  │  └─ 📄 password.policy.ts
│  │  │  └─ 📁 value-objects/
│  │  │     ├─ 📄 email.vo.ts
│  │  │     ├─ 📄 otp-code.vo.ts
│  │  │     ├─ 📄 password.vo.ts
│  │  │     └─ 📄 session-ids.ts
│  │  ├─ 📁 infrastructure/
│  │  │  ├─ 📁 cache/
│  │  │  │  ├─ 📄 dev-otp-viewer.adapter.ts
│  │  │  │  ├─ 📄 noop-user-activity.adapter.ts
│  │  │  │  ├─ 📄 otp-cache.adapter.ts
│  │  │  │  ├─ 📄 resilient-otp-cache.decorator.ts
│  │  │  │  └─ 📄 user-activity.adapter.ts
│  │  │  ├─ 📁 email/
│  │  │  │  ├─ 📄 otp-email-dev.adapter.ts
│  │  │  │  └─ 📄 otp-email-production.adapter.ts
│  │  │  ├─ 📁 jwt/
│  │  │  │  ├─ 📄 jwt.adapter.ts
│  │  │  │  └─ 📄 token-config.factory.ts
│  │  │  ├─ 📁 oauth/
│  │  │  │  ├─ 📄 facebook.adapter.ts
│  │  │  │  ├─ 📄 google.adapter.ts
│  │  │  │  ├─ 📄 oauth-config.util.ts
│  │  │  │  └─ 📄 oauth-profile.mapper.ts
│  │  │  ├─ 📁 otp/
│  │  │  │  ├─ 📄 otp-generator.adapter.ts
│  │  │  │  └─ 📄 otp.adapter.ts
│  │  │  ├─ 📁 password/
│  │  │  │  └─ 📄 password-hasher.adapter.ts
│  │  │  ├─ 📁 prisma/
│  │  │  │  ├─ 📄 user.prisma.mapper.ts
│  │  │  │  └─ 📄 user.repository.adapter.ts
│  │  │  ├─ 📁 session/
│  │  │  │  ├─ 📄 jti-allowlist.adapter.ts
│  │  │  │  ├─ 📄 jti-generator.adapter.ts
│  │  │  │  ├─ 📄 session-tokens.adapter.ts
│  │  │  │  └─ 📄 user-session-index.adapter.ts
│  │  │  └─ 📁 uow/
│  │  │     └─ 📄 prisma.uow.adapter.ts
│  │  ├─ 📁 interface/
│  │  │  ├─ 📁 controllers/
│  │  │  │  ├─ 📄 auth.controller.ts
│  │  │  │  ├─ 📄 csrf.controller.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  ├─ 📁 decorators/
│  │  │  │  ├─ 📄 current-user.decorator.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  ├─ 📁 dto/
│  │  │  │  ├─ 📁 request/
│  │  │  │  │  ├─ 📄 change-password.request.dto.ts
│  │  │  │  │  ├─ 📄 forget-password.request.dto.ts
│  │  │  │  │  ├─ 📄 index.ts
│  │  │  │  │  ├─ 📄 resend-otp.request.dto.ts
│  │  │  │  │  ├─ 📄 reset-password.request.dto.ts
│  │  │  │  │  ├─ 📄 sign-in.request.dto.ts
│  │  │  │  │  ├─ 📄 sign-up.request.dto.ts
│  │  │  │  │  └─ 📄 verify-otp.request.dto.ts
│  │  │  │  ├─ 📁 response/
│  │  │  │  │  ├─ 📄 auth-response.dto.ts
│  │  │  │  │  └─ 📄 index.ts
│  │  │  │  ├─ 📄 auth-base.dto.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  ├─ 📁 guards/
│  │  │  │  ├─ 📄 access-token.guard.ts
│  │  │  │  ├─ 📄 index.ts
│  │  │  │  └─ 📄 refresh-token.guard.ts
│  │  │  ├─ 📁 interceptors/
│  │  │  │  ├─ 📄 index.ts
│  │  │  │  └─ 📄 track-last-activity.interceptor.ts
│  │  │  ├─ 📁 jobs/
│  │  │  │  └─ 📄 user-activity-flush.job.ts
│  │  │  ├─ 📁 swagger/
│  │  │  │  ├─ 📄 auth.swagger.ts
│  │  │  │  ├─ 📄 csrf.swagger.ts
│  │  │  │  └─ 📄 index.ts
│  │  │  └─ 📁 validators/
│  │  │     ├─ 📄 index.ts
│  │  │     ├─ 📄 password.decorator.ts
│  │  │     └─ 📄 password.validator.ts
│  │  ├─ 📄 auth.module.ts
│  │  └─ 📄 index.ts
│  ├─ 📁 dev/
│  │  ├─ 📁 templates/
│  │  ├─ 📄 dev-otp-viewer.controller.ts
│  │  └─ 📄 dev.module.ts
│  └─ 📁 health/
│     ├─ 📁 application/
│     │  └─ 📄 database-health.port.ts
│     ├─ 📁 infrastructure/
│     │  └─ 📄 prisma-database-health.adapter.ts
│     ├─ 📁 interface/
│     │  └─ 📄 health.controller.ts
│     └─ 📄 health.module.ts
├─ 📁 platform/
│  ├─ 📁 jwt/
│  │  ├─ 📄 jti.provider.ts
│  │  ├─ 📄 jwt.module.ts
│  │  └─ 📄 jwt.service.ts
│  ├─ 📁 outbox/
│  │  ├─ 📄 outbox-relay.service.ts
│  │  ├─ 📄 outbox.module.ts
│  │  └─ 📄 prisma-outbox.adapter.ts
│  ├─ 📁 prisma/
│  │  ├─ 📄 prisma.module.ts
│  │  └─ 📄 prisma.service.ts
│  ├─ 📁 queue/
│  │  ├─ 📁 config/
│  │  │  └─ 📄 email-queue.config.ts
│  │  ├─ 📁 processors/
│  │  │  └─ 📄 email-queue.processor.ts
│  │  ├─ 📁 services/
│  │  │  └─ 📄 email-queue.service.ts
│  │  ├─ 📁 types/
│  │  │  └─ 📄 email-queue.types.ts
│  │  └─ 📄 email-queue.module.ts
│  └─ 📁 redis/
│     ├─ 📄 redis.module.ts
│     └─ 📄 redis.service.ts
├─ 📄 app-http.module.ts
├─ 📄 app.module.ts
└─ 📄 main.ts
```

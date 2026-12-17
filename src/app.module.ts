import {type MiddlewareConsumer, Module, type NestModule} from '@nestjs/common';
import {APP_FILTER, APP_GUARD, APP_INTERCEPTOR} from '@nestjs/core';
import {AppHttpModule} from './app-http.module';
import {DDoSProtectionGuard} from '@common/guards/ddos-protection.guard';
import {GeolocationGuard} from '@common/guards/geolocation.guard';
import {IPControlGuard} from '@common/guards/ip-control.guard';
import {GlobalExceptionFilter} from '@common/filters/global-exception.filter';
import {ThrottlerBehindProxyGuard} from '@common/guards/throttler-proxy.guard';
import {LoggingInterceptor} from '@common/interceptors/logging.interceptor';
import {VersionDeprecationInterceptor} from '@common/interceptors/version-deprecation.interceptor';
import {LoggerModule} from '@common/observability/logger/logger.module';
import {ClockModule} from '@common/time/clock.module';
import {ScheduleModule} from '@nestjs/schedule';
import {OutboxModule} from '@platform/outbox/outbox.module';
import {RequestIdMiddleware} from '@common/observability/x-request-id.middleware';
import {SecurityModule} from '@common/security/security.module';
import {ConfigModule} from '@config/config.module';
import {HealthModule} from '@modules/health/health.module';
import {DevModule} from '@modules/dev/dev.module';
import {PrismaModule} from '@platform/prisma/prisma.module';
import {RedisModule} from '@platform/redis/redis.module';

// Conditionally import DevModule only in development
const isDevelopment = process.env.NODE_ENV === 'development';
const devModuleImport = isDevelopment ? [DevModule] : [];

@Module({
  imports: [ConfigModule, ScheduleModule.forRoot(), ClockModule, PrismaModule, RedisModule, LoggerModule, OutboxModule, SecurityModule, AppHttpModule, HealthModule, ...devModuleImport],
  providers: [
    // Every error → RFC 9457 Problem Details (application/problem+json)
    {
      provide: APP_FILTER,
      useClass: GlobalExceptionFilter
    },
    {
      provide: APP_INTERCEPTOR,
      useClass: LoggingInterceptor
    },
    {
      provide: APP_INTERCEPTOR,
      useClass: VersionDeprecationInterceptor
    },
    {
      provide: APP_GUARD,
      useClass: ThrottlerBehindProxyGuard
    },
    {
      provide: APP_GUARD,
      useClass: DDoSProtectionGuard
    },
    {
      provide: APP_GUARD,
      useClass: IPControlGuard
    },
    {
      provide: APP_GUARD,
      useClass: GeolocationGuard
    }
  ]
})
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer): void {
    // Sets/echoes X-Request-Id; used as `traceId` in logs and Problem Details
    consumer.apply(RequestIdMiddleware).forRoutes('{*splat}');
  }
}

import {MailerModule} from '@nestjs-modules/mailer';
import {Module} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {APP_INTERCEPTOR} from '@nestjs/core';
import {LOGGER_PORT} from '@common/observability/logger/di-tokens';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {LoggerModule} from '@common/observability/logger/logger.module';
import {LoggerService} from '@common/observability/logger/logger.service';
import {UNIT_OF_WORK_PORT} from '@common/persistence/uow/di-tokens';
import authConfig, {type AuthConfig} from '@config/auth.config';
import {PlatformJwtModule} from '@platform/jwt/jwt.module';
import {PrismaModule} from '@platform/prisma/prisma.module';
import {EmailQueueModule} from '@platform/queue/email-queue.module';
import {EmailQueueService} from '@platform/queue/services/email-queue.service';
import {RedisModule} from '@platform/redis/redis.module';
import {
  USER_ACTIVITY_PORT,
  SESSION_TOKENS_PORT,
  OTP_PORT,
  DEV_OTP_VIEWER_PORT,
  EMAIL_SERVICE_PORT,
  JTI_ALLOWLIST_PORT,
  JTI_GENERATOR_PORT,
  JWT_SERVICE_PORT,
  OTP_CACHE_PORT,
  OTP_GENERATOR_PORT,
  OTP_LOCKOUT_POLICY,
  PASSWORD_HASHER_PORT,
  USER_REPOSITORY_PORT,
  USER_SESSION_INDEX_PORT
} from './application/di-tokens';
import type {DevOtpViewerPort} from './domain/ports/dev-otp-viewer.port';
import {AuthAuditHandler} from './application/event-handlers/auth-audit.handler';
import {AuthService} from './application/services/auth.service';
import {OtpLockoutPolicy} from './domain/services/otp-lockout.policy';
import {FlushUserActivityUseCase} from './application/use-cases/flush-user-activity.usecase';
import {RecordUserActivityUseCase} from './application/use-cases/record-user-activity.usecase';
import {UserActivityFlushJob} from './interface/jobs/user-activity-flush.job';
import {OtpAdapter} from './infrastructure/otp/otp.adapter';
import {SessionTokensAdapter} from './infrastructure/session/session-tokens.adapter';
import {ChangePasswordUseCase} from './application/use-cases/change-password.usecase';
import {ForgetPasswordUseCase} from './application/use-cases/forget-password.usecase';
import {LogoutAllDevicesUseCase} from './application/use-cases/logout-all-devices.usecase';
import {ResetPasswordUseCase} from './application/use-cases/reset-password.usecase';
import {OAuthSignInUseCase} from './application/use-cases/oauth-sign-in.usecase';
import {RefreshTokenUseCase} from './application/use-cases/refresh-token.usecase';
import {RegisterUserUseCase} from './application/use-cases/register-user.usecase';
import {ResendOtpUseCase} from './application/use-cases/resend-otp.usecase';
import {SignInUseCase} from './application/use-cases/sign-in.usecase';
import {VerifyOtpUseCase} from './application/use-cases/verify-otp.usecase';
import {NoopUserActivityAdapter} from './infrastructure/cache/noop-user-activity.adapter';
import {ResilientOtpCache} from './infrastructure/cache/resilient-otp-cache.decorator';
import {UserActivityAdapter} from './infrastructure/cache/user-activity.adapter';
import {DevOtpViewerAdapter} from './infrastructure/cache/dev-otp-viewer.adapter';
import {OtpCacheAdapter} from './infrastructure/cache/otp-cache.adapter';
import {EmailServiceMockAdapter} from './infrastructure/email/otp-email-dev.adapter';
import {EmailServiceProductionAdapter} from './infrastructure/email/otp-email-production.adapter';
import {JwtServiceAdapter} from './infrastructure/jwt/jwt.adapter';
import {FacebookStrategy} from './infrastructure/oauth/facebook.adapter';
import {GoogleStrategy} from './infrastructure/oauth/google.adapter';
import {OtpGeneratorAdapter} from './infrastructure/otp/otp-generator.adapter';
import {PasswordHasherAdapter} from './infrastructure/password/password-hasher.adapter';
import {UserRepositoryAdapter} from './infrastructure/prisma/user.repository.adapter';
import {JtiAllowlistAdapter} from './infrastructure/session/jti-allowlist.adapter';
import {JtiGeneratorAdapter} from './infrastructure/session/jti-generator.adapter';
import {UserSessionIndexAdapter} from './infrastructure/session/user-session-index.adapter';
import {PrismaUnitOfWork} from './infrastructure/uow/prisma.uow.adapter';
import {AuthController} from './interface/controllers/auth.controller';
import {AccessTokenGuard} from './interface/guards/access-token.guard';
import {RefreshTokenGuard} from './interface/guards/refresh-token.guard';
import {TrackLastActivityInterceptor} from './interface/interceptors/track-last-activity.interceptor';
import {PasswordValidator} from './interface/validators/password.validator';

@Module({
  imports: [
    MailerModule.forRootAsync({
      useFactory: (config: AuthConfig) => ({
        transport: {
          host: config.email.host,
          port: config.email.port,
          secure: false,
          auth: {
            user: config.email.email,
            pass: config.email.pass
          }
        }
      }),
      inject: [authConfig.KEY]
    }),
    PrismaModule,
    RedisModule,
    LoggerModule,
    PlatformJwtModule,
    EmailQueueModule
  ],
  controllers: [AuthController],
  providers: [
    // Guards & OAuth strategies
    AccessTokenGuard,
    RefreshTokenGuard,
    GoogleStrategy,
    FacebookStrategy,
    // Application Layer
    AuthService,
    AuthAuditHandler,
    RecordUserActivityUseCase,
    FlushUserActivityUseCase,
    UserActivityFlushJob,
    // Application Use Cases
    RegisterUserUseCase,
    SignInUseCase,
    VerifyOtpUseCase,
    ResendOtpUseCase,
    ForgetPasswordUseCase,
    ChangePasswordUseCase,
    RefreshTokenUseCase,
    OAuthSignInUseCase,
    LogoutAllDevicesUseCase,
    ResetPasswordUseCase,
    // Infrastructure Services
    {
      provide: USER_REPOSITORY_PORT,
      useClass: UserRepositoryAdapter
    },
    UserRepositoryAdapter,
    // Email Service - Use different adapter based on environment
    {
      provide: EMAIL_SERVICE_PORT,
      useFactory: (emailQueueService: EmailQueueService, devOtpViewer: DevOtpViewerPort, logger: LoggerService, config: ConfigService) => {
        const isDevelopment = config.get<string>('NODE_ENV', 'development') === 'development';
        return isDevelopment ? new EmailServiceMockAdapter(devOtpViewer, logger) : new EmailServiceProductionAdapter(emailQueueService, logger);
      },
      inject: [EmailQueueService, DEV_OTP_VIEWER_PORT, LoggerService, ConfigService]
    },
    {
      provide: DEV_OTP_VIEWER_PORT,
      useClass: DevOtpViewerAdapter
    },
    // Decorator: Redis OTP cache wrapped so failures surface as CacheError (503)
    {
      provide: OTP_CACHE_PORT,
      useFactory: (redisCache: OtpCacheAdapter, logger: LoggerPort) => new ResilientOtpCache(redisCache, logger),
      inject: [OtpCacheAdapter, LOGGER_PORT]
    },
    OtpCacheAdapter,
    // Null Object: tracking disabled → NoopUserActivityAdapter, so callers never check a flag
    {
      provide: USER_ACTIVITY_PORT,
      useFactory: (config: AuthConfig, redisActivity: UserActivityAdapter) =>
        config.lastActivity.enabled ? redisActivity : new NoopUserActivityAdapter(),
      inject: [authConfig.KEY, UserActivityAdapter]
    },
    UserActivityAdapter,
    {
      provide: JWT_SERVICE_PORT,
      useClass: JwtServiceAdapter
    },
    JwtServiceAdapter,
    {
      provide: PASSWORD_HASHER_PORT,
      useClass: PasswordHasherAdapter
    },
    PasswordHasherAdapter,
    {
      provide: OTP_GENERATOR_PORT,
      useClass: OtpGeneratorAdapter
    },
    OtpGeneratorAdapter,
    {
      provide: UNIT_OF_WORK_PORT,
      useClass: PrismaUnitOfWork
    },
    PrismaUnitOfWork,
    // Session / token security
    {
      provide: JTI_ALLOWLIST_PORT,
      useClass: JtiAllowlistAdapter
    },
    {
      provide: JTI_GENERATOR_PORT,
      useClass: JtiGeneratorAdapter
    },
    {
      provide: USER_SESSION_INDEX_PORT,
      useClass: UserSessionIndexAdapter
    },
    {
      provide: SESSION_TOKENS_PORT,
      useClass: SessionTokensAdapter
    },
    {
      provide: OTP_LOCKOUT_POLICY,
      useFactory: (config: AuthConfig) => new OtpLockoutPolicy(config.otp.otpMaxFailedAttempts, config.otp.otpLockoutTime),
      inject: [authConfig.KEY]
    },
    {
      provide: OTP_PORT,
      useClass: OtpAdapter
    },
    // Validators
    PasswordValidator,
    // Interceptors
    {
      provide: APP_INTERCEPTOR,
      useClass: TrackLastActivityInterceptor
    }
  ],
  // Public surface — keep in sync with ./index.ts
  exports: [AuthService, AccessTokenGuard, PlatformJwtModule]
})
export class AuthModule {}

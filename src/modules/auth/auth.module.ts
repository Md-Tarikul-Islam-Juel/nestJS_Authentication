import { MailerModule } from '@nestjs-modules/mailer';
import { Module } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { APP_INTERCEPTOR } from '@nestjs/core';
import { ScheduleModule } from '@nestjs/schedule';
import { LoggerModule } from '../../common/observability/logger/logger.module';
import { LoggerService } from '../../common/observability/logger/logger.service';
import { UNIT_OF_WORK_PORT } from '../../common/persistence/uow/di-tokens';
import { PlatformJwtModule } from '../../platform/jwt/jwt.module';
import { PrismaModule } from '../../platform/prisma/prisma.module';
import { EmailQueueModule } from '../../platform/queue/email-queue.module';
import { EmailQueueService } from '../../platform/queue/services/email-queue.service';
import { RedisModule } from '../../platform/redis/redis.module';
import {
  ACTIVITY_CACHE_PORT,
  DEV_OTP_VIEWER_PORT,
  EMAIL_SERVICE_PORT,
  JTI_ALLOWLIST_PORT,
  JTI_GENERATOR_PORT,
  JWT_SERVICE_PORT,
  OTP_CACHE_PORT,
  OTP_GENERATOR_PORT,
  PASSWORD_HASHER_PORT,
  USER_REPOSITORY_PORT,
  USER_SESSION_INDEX_PORT
} from './application/di-tokens';
import type { DevOtpViewerPort } from './domain/ports/dev-otp-viewer.port';
import { AuthService } from './application/services/auth.service';
import { CommonAuthService } from './application/services/common-auth.service';
import { LastActivityTrackService } from './application/services/last-activity-track.service';
import { OtpService } from './application/services/otp.service';
import { UserService } from './application/services/user.service';
import { ChangePasswordUseCase } from './application/use-cases/change-password.use-case';
import { ForgetPasswordUseCase } from './application/use-cases/forget-password.use-case';
import { LogoutAllDevicesUseCase } from './application/use-cases/logout-all-devices.use-case';
import { OAuthSignInUseCase } from './application/use-cases/oauth-sign-in.use-case';
import { RefreshTokenUseCase } from './application/use-cases/refresh-token.use-case';
import { RegisterUserUseCase } from './application/use-cases/register-user.use-case';
import { ResendOtpUseCase } from './application/use-cases/resend-otp.use-case';
import { SignInUseCase } from './application/use-cases/sign-in.use-case';
import { VerifyOtpUseCase } from './application/use-cases/verify-otp.use-case';
import { ActivityCacheAdapter } from './infrastructure/cache/activity-cache.adapter';
import { DevOtpViewerAdapter } from './infrastructure/cache/dev-otp-viewer.adapter';
import { OtpCacheAdapter } from './infrastructure/cache/otp-cache.adapter';
import { EmailServiceMockAdapter } from './infrastructure/email/otp-email-dev.adapter';
import { EmailServiceProductionAdapter } from './infrastructure/email/otp-email-production.adapter';
import { JwtServiceAdapter } from './infrastructure/jwt/jwt.adapter';
import { FacebookStrategy } from './infrastructure/oauth/facebook.adapter';
import { GoogleStrategy } from './infrastructure/oauth/google.adapter';
import { OtpGeneratorAdapter } from './infrastructure/otp/otp-generator.adapter';
import { PasswordHasherAdapter } from './infrastructure/password/password-hasher.adapter';
import { UserRepositoryAdapter } from './infrastructure/prisma/user.repository.adapter';
import { JtiAllowlistAdapter } from './infrastructure/session/jti-allowlist.adapter';
import { JtiGeneratorAdapter } from './infrastructure/session/jti-generator.adapter';
import { UserSessionIndexAdapter } from './infrastructure/session/user-session-index.adapter';
import { PrismaUnitOfWork } from './infrastructure/uow/prisma.uow.adapter';
import { AuthController } from './interface/controllers/auth.controller';
import { AccessTokenGuard } from './interface/guards/access-token.guard';
import { RefreshTokenGuard } from './interface/guards/refresh-token.guard';
import { TrackLastActivityInterceptor } from './interface/interceptors/track-last-activity.interceptor';
import { PasswordValidator } from './interface/validators/password.validator';

@Module({
  imports: [
    ScheduleModule.forRoot(),
    MailerModule.forRootAsync({
      useFactory: async (config: ConfigService) => ({
        transport: {
          host: config.get<string>('authConfig.email.host'),
          port: config.get<number>('authConfig.email.port'),
          secure: false,
          auth: {
            user: config.get<string>('authConfig.email.email'),
            pass: config.get<string>('authConfig.email.pass')
          }
        }
      }),
      inject: [ConfigService]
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
    CommonAuthService,
    LastActivityTrackService,
    OtpService,
    UserService,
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
    // Infrastructure Services
    {
      provide: USER_REPOSITORY_PORT,
      useClass: UserRepositoryAdapter
    },
    UserRepositoryAdapter,
    // Email Service - Use different adapter based on environment
    {
      provide: EMAIL_SERVICE_PORT,
      useFactory: (
        emailQueueService: EmailQueueService,
        devOtpViewer: DevOtpViewerPort,
        logger: LoggerService,
        config: ConfigService
      ) => {
        const isDevelopment = config.get<string>('NODE_ENV', 'development') === 'development';
        return isDevelopment
          ? new EmailServiceMockAdapter(devOtpViewer, logger)
          : new EmailServiceProductionAdapter(emailQueueService, logger);
      },
      inject: [EmailQueueService, DEV_OTP_VIEWER_PORT, LoggerService, ConfigService]
    },
    {
      provide: DEV_OTP_VIEWER_PORT,
      useClass: DevOtpViewerAdapter
    },
    {
      provide: OTP_CACHE_PORT,
      useClass: OtpCacheAdapter
    },
    OtpCacheAdapter,
    {
      provide: ACTIVITY_CACHE_PORT,
      useClass: ActivityCacheAdapter
    },
    ActivityCacheAdapter,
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
    // Validators
    PasswordValidator,
    // Interceptors
    {
      provide: APP_INTERCEPTOR,
      useClass: TrackLastActivityInterceptor
    }
  ],
  // Public surface — keep in sync with ./index.ts
  exports: [AuthService, LastActivityTrackService, AccessTokenGuard, PlatformJwtModule]
})
export class AuthModule {}

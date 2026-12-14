import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { RedisModule } from '../../platform/redis/redis.module';
import { DEV_OTP_VIEWER_PORT } from '../auth/application/di-tokens';
import { DevOtpViewerAdapter } from '../auth/infrastructure/cache/dev-otp-viewer.adapter';
import { DevOtpViewerController } from './dev-otp-viewer.controller';

/**
 * Development Module
 * Contains development-only features like OTP viewer
 * Should only be imported in development environment
 */
@Module({
  imports: [ConfigModule, RedisModule],
  controllers: [DevOtpViewerController],
  providers: [{provide: DEV_OTP_VIEWER_PORT, useClass: DevOtpViewerAdapter}],
  exports: [DEV_OTP_VIEWER_PORT]
})
export class DevModule {}

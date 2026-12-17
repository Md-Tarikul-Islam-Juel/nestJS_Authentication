import {Inject, Injectable} from '@nestjs/common';
import {Cron, CronExpression} from '@nestjs/schedule';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {LOGGER_PORT} from '../../application/di-tokens';
import {AuthService} from '../../application/services/auth.service';

/** Scheduler trigger only: the work lives in FlushUserActivityUseCase (via the AuthService facade). */
@Injectable()
export class UserActivityFlushJob {
  constructor(
    private readonly authService: AuthService,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort
  ) {}

  @Cron(CronExpression.EVERY_10_MINUTES)
  async run(): Promise<void> {
    try {
      const result = await this.authService.flushUserActivity();
      if (!result.skipped) {
        this.logger.info(`User activity flushed: ${result.flushed} ok, ${result.failed} failed`, 'UserActivityFlushJob');
      }
    } catch (error) {
      // A failed run is retried on the next schedule; never crash the scheduler
      this.logger.error('User activity flush failed', 'UserActivityFlushJob', error instanceof Error ? error.stack : undefined);
    }
  }
}

import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {Cron, CronExpression} from '@nestjs/schedule';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import type {ActivityCachePort} from '../../domain/ports/activity-cache.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {ACTIVITY_CACHE_PORT, LOGGER_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import {DEFAULT_IO_TIMEOUT_MS, withTimeout} from '@common/utils/with-timeout';

/**
 * Last Activity Track Service
 * Records user activity in Redis per request and flushes it to the DB every 10 minutes.
 * Everything is a no-op when `TRACK_LAST_ACTIVITY_ENABLED=false`.
 */
@Injectable()
export class LastActivityTrackService {
  private readonly TTL = 30 * 60;
  private redisKey = 'trackLastActivity';
  /** From `authConfig.lastActivity.enabled` (env `TRACK_LAST_ACTIVITY_ENABLED`). */
  readonly isEnabled: boolean;

  constructor(
    configService: ConfigService,
    @Inject(ACTIVITY_CACHE_PORT)
    private readonly activityCache: ActivityCachePort,
    @Inject(USER_REPOSITORY_PORT)
    private readonly userRepository: UserRepositoryPort,
    @Inject(LOGGER_PORT)
    private readonly logger: LoggerPort
  ) {
    this.isEnabled = configService.getOrThrow<boolean>('authConfig.lastActivity.enabled');
  }

  async updateLastActivityToRedis(userId: number): Promise<void> {
    if (!this.isEnabled) return;
    const now = new Date().toISOString();
    await this.activityCache.set(`${this.redisKey}:${userId}`, now, this.TTL);
  }

  async updateLastActivityInDB(userId: number): Promise<void> {
    if (!this.isEnabled) return;
    try {
      const user = await this.userRepository.findById(userId);

      if (!user) {
        // User not found or soft-deleted, skip update
        return;
      }

      await withTimeout(this.userRepository.updateLastActivityAt(userId, new Date()), DEFAULT_IO_TIMEOUT_MS, 'Database timeout');
    } catch (error) {
      // Best-effort: last activity tracking must not fail the main operation
      this.logger.warn('Failed to update last activity in DB', 'LastActivityTrackService.updateLastActivityInDB()', undefined, {
        userId,
        error: error instanceof Error ? error.message : String(error)
      });
    }
  }

  @Cron(CronExpression.EVERY_10_MINUTES)
  async batchUpdateLastActivity(): Promise<void> {
    if (!this.isEnabled) return;
    const keys = await this.activityCache.keys(`${this.redisKey}:*`);

    for (const key of keys) {
      const userId = parseInt(key.split(':')[1], 10);
      const lastActiveTime = await this.activityCache.get(key);

      if (lastActiveTime) {
        try {
          const user = await this.userRepository.findById(userId);

          if (user) {
            await this.userRepository.updateLastActivityAt(userId, new Date(lastActiveTime));
          }

          // Delete key regardless of whether user exists (cleanup)
          await this.activityCache.delete(key);
        } catch (error) {
          // Skip failed updates, continue with next key
          this.logger.warn('Failed to flush last activity', 'LastActivityTrackService.batchUpdateLastActivity()', undefined, {
            userId,
            error: error instanceof Error ? error.message : String(error)
          });
        }
      }
    }
  }
}

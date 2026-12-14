import {Inject, Injectable} from '@nestjs/common';
import {Cron, CronExpression} from '@nestjs/schedule';
import type {LoggerPort} from '../../../../common/observability/logger/logger.port';
import type {ActivityCachePort} from '../../domain/ports/activity-cache.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {ACTIVITY_CACHE_PORT, LOGGER_PORT, USER_REPOSITORY_PORT} from '../di-tokens';

/**
 * Last Activity Track Service
 * Application layer service for tracking user activity
 * Following Clean Architecture: all database queries go through repository
 */
@Injectable()
export class LastActivityTrackService {
  private readonly TTL = 30 * 60;
  private redisKey = 'trackLastActivity';

  constructor(
    @Inject(ACTIVITY_CACHE_PORT)
    private readonly activityCache: ActivityCachePort,
    @Inject(USER_REPOSITORY_PORT)
    private readonly userRepository: UserRepositoryPort,
    @Inject(LOGGER_PORT)
    private readonly logger: LoggerPort
  ) {}

  async updateLastActivityToRedis(userId: number): Promise<void> {
    const now = new Date().toISOString();
    await this.activityCache.set(`${this.redisKey}:${userId}`, now, this.TTL);
  }

  async updateLastActivityInDB(userId: number): Promise<void> {
    try {
      // Following Clean Architecture: all database queries go through repository
      const user = await this.userRepository.findById(userId);

      if (!user) {
        // User not found or soft-deleted, skip update
        return;
      }

      const now = new Date();
      await Promise.race([
        this.userRepository.updateLastActivityAt(userId, now),
        new Promise((_, reject) => setTimeout(() => reject(new Error('Database timeout')), 5000))
      ]);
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
    const keys = await this.activityCache.keys(`${this.redisKey}:*`);

    for (const key of keys) {
      const userId = parseInt(key.split(':')[1], 10);
      const lastActiveTime = await this.activityCache.get(key);

      if (lastActiveTime) {
        try {
          // Following Clean Architecture: all database queries go through repository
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

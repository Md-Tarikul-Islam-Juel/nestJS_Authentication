import {Inject, Injectable} from '@nestjs/common';
import {LOGGER_PORT} from '@common/observability/logger/di-tokens';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import {RedisService} from '@platform/redis/redis.service';
import type {UserActivityPort} from '../../domain/ports/user-activity.port';

const KEY_PREFIX = 'trackLastActivity:';
const FLUSH_LOCK_KEY = 'trackLastActivity-flush-lock';
const ID_PATTERN = /^\d{1,19}$/;
/** How long a pending timestamp survives if the flush job never runs. */
const ENTRY_TTL_SECONDS = 30 * 60;

/**
 * Redis implementation of UserActivityPort. Bound only when tracking is enabled
 * (`TRACK_LAST_ACTIVITY_ENABLED`); otherwise NoopUserActivityAdapter is used.
 */
@Injectable()
export class UserActivityAdapter implements UserActivityPort {
  constructor(
    private readonly redis: RedisService,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort
  ) {}

  async record(userId: bigint): Promise<void> {
    try {
      await this.redis.set(`${KEY_PREFIX}${userId}`, this.clock.now().toISOString(), ENTRY_TTL_SECONDS);
    } catch (error) {
      this.logger.warn('Failed to record user activity', 'UserActivityAdapter.record', undefined, {
        userId,
        error: error instanceof Error ? error.message : String(error)
      });
    }
  }

  async pendingUserIds(): Promise<bigint[]> {
    const keys = await this.redis.scan(`${KEY_PREFIX}*`);
    return keys
      .map(key => key.slice(KEY_PREFIX.length))
      .filter(id => ID_PATTERN.test(id))
      .map(id => BigInt(id));
  }

  async take(userId: bigint): Promise<Date | null> {
    const value = await this.redis.getdel(`${KEY_PREFIX}${userId}`);
    if (!value) return null;
    const at = new Date(value);
    return Number.isNaN(at.getTime()) ? null : at;
  }

  acquireFlushLock(ttlSeconds: number): Promise<boolean> {
    return this.redis.setIfAbsent(FLUSH_LOCK_KEY, '1', ttlSeconds);
  }
}

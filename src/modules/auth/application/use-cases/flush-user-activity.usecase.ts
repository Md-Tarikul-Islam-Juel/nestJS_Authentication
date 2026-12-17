import {Inject, Injectable} from '@nestjs/common';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import type {UserActivityPort} from '../../domain/ports/user-activity.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {LOGGER_PORT, USER_ACTIVITY_PORT, USER_REPOSITORY_PORT} from '../di-tokens';

/** Lock TTL: longer than a normal flush, shorter than the schedule interval (10 min). */
const FLUSH_LOCK_SECONDS = 5 * 60;

export interface FlushUserActivityResult {
  flushed: number;
  failed: number;
  skipped: boolean;
}

/**
 * Persist pending "last seen" timestamps from the cache to the database.
 * One instance at a time (distributed lock); one bad entry never stops the batch.
 */
@Injectable()
export class FlushUserActivityUseCase {
  constructor(
    @Inject(USER_ACTIVITY_PORT) private readonly userActivity: UserActivityPort,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort
  ) {}

  async execute(): Promise<FlushUserActivityResult> {
    // false when tracking is disabled or another instance is already flushing
    if (!(await this.userActivity.acquireFlushLock(FLUSH_LOCK_SECONDS))) {
      return {flushed: 0, failed: 0, skipped: true};
    }

    let flushed = 0;
    let failed = 0;

    for (const userId of await this.userActivity.pendingUserIds()) {
      try {
        // GETDEL: a newer timestamp written after this point stays in the cache for the next run
        const lastActiveAt = await this.userActivity.take(userId);
        if (!lastActiveAt) continue;
        await this.userRepository.updateLastActivityAt(userId, lastActiveAt); // no-op for deleted users
        flushed++;
      } catch (error) {
        failed++;
        this.logger.warn('Failed to flush user activity', 'FlushUserActivityUseCase', undefined, {
          userId,
          error: error instanceof Error ? error.message : String(error)
        });
      }
    }

    return {flushed, failed, skipped: false};
  }
}

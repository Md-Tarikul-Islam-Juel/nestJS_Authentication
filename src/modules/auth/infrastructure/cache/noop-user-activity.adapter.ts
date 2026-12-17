import type {UserActivityPort} from '../../domain/ports/user-activity.port';

/**
 * Null Object for UserActivityPort, bound when tracking is disabled.
 * Records nothing and never takes the flush lock, so the flush job is skipped.
 */
export class NoopUserActivityAdapter implements UserActivityPort {
  async record(_userId: bigint): Promise<void> {}

  async pendingUserIds(): Promise<bigint[]> {
    return [];
  }

  async take(_userId: bigint): Promise<Date | null> {
    return null;
  }

  async acquireFlushLock(_ttlSeconds: number): Promise<boolean> {
    return false;
  }
}

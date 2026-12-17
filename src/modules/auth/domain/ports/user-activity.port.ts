/**
 * "Last seen" tracking. Activity is recorded in a fast store and flushed to the database in batches.
 * Implementations are best-effort: tracking must never fail the request it observes.
 */
export interface UserActivityPort {
  /** Record that the user is active now. Never throws; no-op when tracking is disabled. */
  record(userId: bigint): Promise<void>;

  /** Users with a pending "last seen" timestamp (malformed entries are skipped). */
  pendingUserIds(): Promise<bigint[]>;

  /** Atomically read and remove the pending timestamp of one user. */
  take(userId: bigint): Promise<Date | null>;

  /** Cluster-wide flush lock. Returns false when tracking is disabled or another instance holds it. */
  acquireFlushLock(ttlSeconds: number): Promise<boolean>;
}

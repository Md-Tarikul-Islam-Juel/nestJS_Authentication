import {type User} from '../entities/user.entity';
import {type LoginSource} from '../enums/login-source.enum';
import {type Email} from '../value-objects/email.vo';

/**
 * Opaque transaction handle.
 * The domain does not know the persistence technology; infrastructure adapters
 * cast this to their concrete transaction client (e.g. Prisma.TransactionClient).
 */
export type TransactionHandle = unknown;

/**
 * Data needed to create (or reset) an unverified user during sign-up.
 */
export interface PendingUserData {
  /** Snowflake id used only when a new row is created. */
  id: bigint;
  email: string;
  passwordHash: string;
  firstName?: string;
  lastName?: string;
  loginSource: LoginSource;
  mfaEnabled: boolean;
}

/**
 * User aggregate persistence. Reads exclude soft-deleted users.
 *
 * State changes go through the entity (`user.changePassword(...)`, `user.markAsVerified(...)`)
 * and are persisted with `update(user)`. Counters that concurrent requests change
 * (failed OTP attempts, lock, last activity) have dedicated atomic methods instead —
 * a read-modify-write of those fields would let parallel requests bypass the lockout.
 */
export interface UserRepositoryPort {
  findByEmail(email: Email): Promise<User | null>;
  findById(id: bigint): Promise<User | null>;
  /** Insert a new user. */
  save(user: User): Promise<User>;
  /**
   * Persist the entity-owned fields of an existing, non-deleted user:
   * password, verified, names, mfaEnabled, loginSource, authorizerId, updatedAt.
   * Does NOT write the concurrency-managed fields listed above.
   */
  update(user: User): Promise<User>;

  /**
   * Create an unverified user, or reset an existing unverified user with the same email (atomic upsert).
   * Note: an existing user's password is intentionally left unchanged.
   */
  upsertPendingUser(data: PendingUserData): Promise<User>;

  /** Set last activity for an active (non-deleted) user; no-op if the user is gone. */
  updateLastActivityAt(id: bigint, lastActivityAt: Date): Promise<void>;
  /**
   * Atomically count one failed OTP attempt. When the count reaches `maxAttempts`,
   * the account is locked until `lockUntil`. Returns the new count and whether it locked.
   */
  registerFailedOtpAttempt(id: bigint, maxAttempts: number, lockUntil: Date): Promise<{attempts: number; locked: boolean}>;
  /** Clear failed attempts and any lock after a successful OTP. */
  resetOtpAttempts(id: bigint): Promise<void>;

  /**
   * Returns a transaction-scoped repository bound to the provided transaction handle
   * Following DATABASE_STANDARDS.md: "repo.withTx(tx) returns a repo bound to that tx"
   */
  withTx(tx: TransactionHandle): UserRepositoryPort;
}

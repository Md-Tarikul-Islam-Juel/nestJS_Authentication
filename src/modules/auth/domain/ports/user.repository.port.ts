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
 * Repository Port following DATABASE_STANDARDS.md
 * Supports transaction-scoped operations via withTx()
 * All database queries MUST go through this repository (no direct Prisma access in services)
 */
export interface UserRepositoryPort {
  findByEmail(email: Email): Promise<User | null>;
  findByEmailString(email: string): Promise<User | null>; // Convenience method for string emails
  findById(id: bigint): Promise<User | null>;
  save(user: User): Promise<User>;
  update(user: User): Promise<User>;
  delete(id: bigint): Promise<void>; // Soft delete (sets deletedAt)
  hardDelete(id: bigint): Promise<void>; // Permanent delete (removes record)

  /**
   * Create an unverified user, or reset an existing unverified user with the same email.
   * Note: an existing user's password is intentionally left unchanged.
   */
  upsertPendingUser(data: PendingUserData): Promise<User>;

  // Partial update methods for common operations
  updateVerificationStatus(id: bigint, verified: boolean): Promise<User>;
  updateForgotPasswordStatus(id: bigint, isForgetPassword: boolean): Promise<User>;
  /** Store a new password hash and clear the forget-password flag. Active (non-deleted) users only. */
  updatePassword(id: bigint, hashedPassword: string): Promise<User>;
  updateLogoutPin(id: bigint, logoutPin: string): Promise<User>;
  /** Set last activity for an active (non-deleted) user; no-op if the user is gone. */
  updateLastActivityAt(id: bigint, lastActivityAt: Date): Promise<void>;
  /**
   * Atomically count one failed OTP attempt. When the count reaches `maxAttempts`,
   * the account is locked until `lockUntil`. Returns the new count and whether it locked.
   */
  registerFailedOtpAttempt(id: bigint, maxAttempts: number, lockUntil: Date): Promise<{attempts: number; locked: boolean}>;
  /** Clear failed attempts and any lock after a successful OTP. */
  resetOtpAttempts(id: bigint): Promise<void>;
  getLogoutPin(id: bigint): Promise<string | null>;

  /**
   * Returns a transaction-scoped repository bound to the provided transaction handle
   * Following DATABASE_STANDARDS.md: "repo.withTx(tx) returns a repo bound to that tx"
   */
  withTx(tx: TransactionHandle): UserRepositoryPort;
}

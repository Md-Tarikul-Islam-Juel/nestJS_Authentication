import type {User} from '../entities/user.entity';
import type {OtpCode} from '../value-objects/otp-code.vo';

/**
 * One-time passcodes sent by email (sign-up verification, MFA sign-in, password reset).
 */
export interface OtpPort {
  /** Minutes until a sent OTP expires. */
  readonly expiresInMinutes: number;

  /** Generate, store and email a new OTP. Throws CacheError / EmailServiceError (503). */
  send(email: string): Promise<void>;

  /**
   * Verify and consume the user's OTP (single use). Wrong guesses count toward a lockout.
   * Throws AccountLockedError (403) while locked, InvalidOtpError (401) when wrong, expired or already used.
   */
  consume(user: User, otp: OtpCode): Promise<void>;
}

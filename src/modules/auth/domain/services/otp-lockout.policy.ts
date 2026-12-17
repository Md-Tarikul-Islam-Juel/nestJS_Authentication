/**
 * How many wrong OTPs a user may enter before the account is locked, and for how long.
 * Pure rule object: values come from config, time is passed in.
 */
export class OtpLockoutPolicy {
  constructor(
    readonly maxFailedAttempts: number,
    readonly lockoutMinutes: number
  ) {
    if (!Number.isInteger(maxFailedAttempts) || maxFailedAttempts < 1) {
      throw new Error('OtpLockoutPolicy: maxFailedAttempts must be a positive integer');
    }
    if (!Number.isFinite(lockoutMinutes) || lockoutMinutes <= 0) {
      throw new Error('OtpLockoutPolicy: lockoutMinutes must be positive');
    }
  }

  /** When a lock that starts `now` ends. */
  lockUntil(now: Date): Date {
    return new Date(now.getTime() + this.lockoutMinutes * 60_000);
  }
}

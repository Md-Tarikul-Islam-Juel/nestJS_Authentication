/**
 * OTP Cache Port
 * Domain layer abstraction for OTP caching operations
 */
export interface OtpCachePort {
  /**
   * Store OTP in cache
   * @param email - User email address (used as cache key)
   * @param otp - One-time password code to store
   * @param ttlSeconds - Time-to-live in seconds
   */
  store(email: string, otp: string, ttlSeconds: number): Promise<void>;

  /**
   * Retrieve OTP from cache
   * @param email - User email address (used as cache key)
   * @returns OTP string if found, null otherwise
   */
  get(email: string): Promise<string | null>;

  /**
   * Delete OTP from cache
   * @param email - User email address (used as cache key)
   */
  /**
   * Atomically delete the OTP only if it still equals `otp` (compare-and-delete).
   * Returns true when this call consumed it — guarantees single use under concurrency.
   */
  consumeIfMatches(email: string, otp: string): Promise<boolean>;
}

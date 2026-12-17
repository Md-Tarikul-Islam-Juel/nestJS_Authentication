import type {LoggerPort} from '@common/observability/logger/logger.port';
import {CacheError} from '../../domain/errors/cache-error.error';
import type {OtpCachePort} from '../../domain/ports/otp-cache.port';

/**
 * Decorator over any OtpCachePort: logs a failed cache call and turns it into CacheError (503),
 * so callers get one consistent error instead of raw Redis/timeout errors.
 * Timeouts themselves are applied by RedisService.
 */
export class ResilientOtpCache implements OtpCachePort {
  constructor(
    private readonly inner: OtpCachePort,
    private readonly logger: LoggerPort
  ) {}

  store(email: string, otp: string, ttlSeconds: number): Promise<void> {
    return this.guard('store', 'Failed to store OTP. Please try again.', () => this.inner.store(email, otp, ttlSeconds));
  }

  get(email: string): Promise<string | null> {
    return this.guard('get', 'Failed to read OTP. Please try again.', () => this.inner.get(email));
  }

  consumeIfMatches(email: string, otp: string): Promise<boolean> {
    return this.guard('consumeIfMatches', 'Failed to verify OTP. Please try again.', () => this.inner.consumeIfMatches(email, otp));
  }

  private async guard<T>(operation: string, userMessage: string, call: () => Promise<T>): Promise<T> {
    try {
      return await call();
    } catch (error) {
      this.logger.error('OTP cache call failed', `OtpCache.${operation}`, undefined, {
        error: error instanceof Error ? error.message : String(error)
      });
      throw new CacheError(userMessage);
    }
  }
}

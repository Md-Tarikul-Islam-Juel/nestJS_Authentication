import {timingSafeEqual} from 'crypto';
import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {LOGGER_PORT} from '@common/observability/logger/di-tokens';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {DEFAULT_IO_TIMEOUT_MS, withTimeout} from '@common/utils/with-timeout';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import type {User} from '../../domain/entities/user.entity';
import {AccountLockedError} from '../../domain/errors/account-locked.error';
import {CacheError} from '../../domain/errors/cache-error.error';
import {EmailServiceError} from '../../domain/errors/email-service-error.error';
import {InvalidOtpError} from '../../domain/errors/invalid-otp.error';
import type {EmailServicePort} from '../../domain/ports/email.service.port';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {OtpCachePort} from '../../domain/ports/otp-cache.port';
import type {OtpGeneratorPort} from '../../domain/ports/otp-generator.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {EMAIL_SERVICE_PORT, OTP_CACHE_PORT, OTP_GENERATOR_PORT, USER_REPOSITORY_PORT} from '../../application/di-tokens';

const OTP_LENGTH = 6;

/**
 * OtpPort over the OTP generator, the Redis OTP store, the mailer and the user repository.
 *  - `send`: generate → store (TTL) → email.
 *  - `consume`: lock check → constant-time compare → atomic single-use delete; failures count toward a lockout.
 */
@Injectable()
export class OtpAdapter implements OtpPort {
  readonly expiresInMinutes: number;
  private readonly maxFailedAttempts: number;
  private readonly lockoutMinutes: number;

  constructor(
    configService: ConfigService,
    @Inject(OTP_CACHE_PORT) private readonly otpCache: OtpCachePort,
    @Inject(OTP_GENERATOR_PORT) private readonly otpGenerator: OtpGeneratorPort,
    @Inject(EMAIL_SERVICE_PORT) private readonly emailService: EmailServicePort,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort
  ) {
    this.expiresInMinutes = configService.getOrThrow<number>('authConfig.otp.otpExpireTime');
    this.maxFailedAttempts = configService.getOrThrow<number>('authConfig.otp.otpMaxFailedAttempts');
    this.lockoutMinutes = configService.getOrThrow<number>('authConfig.otp.otpLockoutTime');
  }

  /** Generate, store and email a new OTP. Throws CacheError (503) or EmailServiceError (503). */
  async send(email: string): Promise<void> {
    const otp = this.otpGenerator.generate(OTP_LENGTH);

    try {
      await withTimeout(this.otpCache.store(email, otp, this.expiresInMinutes * 60), DEFAULT_IO_TIMEOUT_MS, 'OTP store timeout');
    } catch (error) {
      this.logger.error('Failed to store OTP', 'OtpAdapter.send', undefined, {error: this.messageOf(error)});
      throw new CacheError('Failed to store OTP. Please try again.');
    }

    try {
      await this.emailService.sendOtpEmail(email, otp, this.expiresInMinutes);
    } catch (error) {
      this.logger.error('Failed to send OTP email', 'OtpAdapter.send', undefined, {error: this.messageOf(error)});
      throw new EmailServiceError(AUTH_MESSAGES.FAILED_TO_SEND_OTP_EMAIL);
    }
  }

  /**
   * Verify and consume the user's OTP (single use).
   * Throws AccountLockedError (403) while locked, InvalidOtpError (401) when wrong, expired or already used.
   */
  async consume(user: User, otp: string): Promise<void> {
    if (user.isLocked() && user.accountLockedUntil) {
      throw new AccountLockedError(Math.ceil((user.accountLockedUntil.getTime() - Date.now()) / 60_000));
    }

    const email = user.email.getValue();
    const stored = await this.otpCache.get(email);

    if (!stored || !this.equalsConstantTime(stored, otp)) {
      await this.registerFailure(user);
      throw new InvalidOtpError();
    }

    // Compare-and-delete: if a parallel request already consumed it, this one fails
    if (!(await this.otpCache.consumeIfMatches(email, otp))) {
      throw new InvalidOtpError();
    }

    await this.userRepository.resetOtpAttempts(user.id);
  }

  private async registerFailure(user: User): Promise<void> {
    const lockUntil = new Date(Date.now() + this.lockoutMinutes * 60_000);
    const {locked} = await this.userRepository.registerFailedOtpAttempt(user.id, this.maxFailedAttempts, lockUntil);
    if (locked) {
      this.logger.warn('Account locked after too many failed OTP attempts', 'OtpAdapter.consume', undefined, {userId: user.id});
      throw new AccountLockedError(this.lockoutMinutes);
    }
  }

  private equalsConstantTime(a: string, b: string): boolean {
    const left = Buffer.from(a);
    const right = Buffer.from(b);
    return left.length === right.length && timingSafeEqual(left, right);
  }

  private messageOf(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
  }
}

import {timingSafeEqual} from 'crypto';
import {Inject, Injectable} from '@nestjs/common';
import {OUTBOX_PORT} from '@common/events/di-tokens';
import type {OutboxPort} from '@common/events/outbox.port';
import {LOGGER_PORT} from '@common/observability/logger/di-tokens';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {UNIT_OF_WORK_PORT} from '@common/persistence/uow/di-tokens';
import type {UnitOfWorkPort} from '@common/persistence/uow/uow.port';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import authConfig, {type AuthConfig} from '@config/auth.config';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {EMAIL_SERVICE_PORT, OTP_CACHE_PORT, OTP_GENERATOR_PORT, OTP_LOCKOUT_POLICY, USER_REPOSITORY_PORT} from '../../application/di-tokens';
import type {User} from '../../domain/entities/user.entity';
import {AccountLockedError} from '../../domain/errors/account-locked.error';
import {EmailServiceError} from '../../domain/errors/email-service-error.error';
import {InvalidOtpError} from '../../domain/errors/invalid-otp.error';
import {AuthEvents} from '../../domain/events/auth.events';
import type {EmailServicePort} from '../../domain/ports/email.service.port';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {OtpCachePort} from '../../domain/ports/otp-cache.port';
import type {OtpGeneratorPort} from '../../domain/ports/otp-generator.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import type {OtpLockoutPolicy} from '../../domain/services/otp-lockout.policy';
import {OtpCode} from '../../domain/value-objects/otp-code.vo';

/**
 * OtpPort over the OTP generator, the OTP cache, the mailer and the user repository.
 *  - `send`: generate → store (TTL) → email.
 *  - `consume`: lock check → constant-time compare → atomic single-use delete;
 *    wrong guesses count toward a lockout defined by OtpLockoutPolicy.
 */
@Injectable()
export class OtpAdapter implements OtpPort {
  readonly expiresInMinutes: number;

  constructor(
    @Inject(authConfig.KEY) config: AuthConfig,
    @Inject(OTP_LOCKOUT_POLICY) private readonly lockoutPolicy: OtpLockoutPolicy,
    @Inject(OTP_CACHE_PORT) private readonly otpCache: OtpCachePort,
    @Inject(OTP_GENERATOR_PORT) private readonly otpGenerator: OtpGeneratorPort,
    @Inject(EMAIL_SERVICE_PORT) private readonly emailService: EmailServicePort,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(UNIT_OF_WORK_PORT) private readonly uow: UnitOfWorkPort,
    @Inject(OUTBOX_PORT) private readonly outbox: OutboxPort,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort
  ) {
    this.expiresInMinutes = config.otp.otpExpireTime;
  }

  /** Generate, store and email a new OTP. Throws CacheError (503) or EmailServiceError (503). */
  async send(email: string): Promise<void> {
    const otp = this.otpGenerator.generate(OtpCode.LENGTH);

    // The OTP cache is wrapped by ResilientOtpCache: failures already surface as CacheError
    await this.otpCache.store(email, otp, this.expiresInMinutes * 60);

    try {
      await this.emailService.sendOtpEmail(email, otp, this.expiresInMinutes);
    } catch (error) {
      this.logger.error('Failed to send OTP email', 'OtpAdapter.send', undefined, {error: error instanceof Error ? error.message : String(error)});
      throw new EmailServiceError(AUTH_MESSAGES.FAILED_TO_SEND_OTP_EMAIL);
    }
  }

  /**
   * Verify and consume the user's OTP (single use).
   * Throws AccountLockedError (403) while locked, InvalidOtpError (401) when wrong, expired or already used.
   */
  async consume(user: User, otp: OtpCode): Promise<void> {
    const now = this.clock.now();
    user.assertNotLocked(now);

    const email = user.email.getValue();
    const stored = await this.otpCache.get(email);

    if (!stored || !this.equalsConstantTime(stored, otp.getValue())) {
      await this.registerFailure(user, now);
      throw new InvalidOtpError();
    }

    // Compare-and-delete: if a parallel request already consumed it, this one fails
    if (!(await this.otpCache.consumeIfMatches(email, otp.getValue()))) {
      throw new InvalidOtpError();
    }

    await this.userRepository.resetOtpAttempts(user.id);
  }

  /** Count the wrong guess atomically; on lock, record AccountLocked in the same transaction. */
  private async registerFailure(user: User, now: Date): Promise<void> {
    const lockUntil = this.lockoutPolicy.lockUntil(now);
    const {locked} = await this.uow.withTransaction(async tx => {
      const result = await this.userRepository.withTx(tx).registerFailedOtpAttempt(user.id, this.lockoutPolicy.maxFailedAttempts, lockUntil);
      if (result.locked) {
        await this.outbox.add([AuthEvents.accountLocked(user.id, lockUntil, now)], tx);
      }
      return result;
    });

    if (locked) {
      this.logger.warn('Account locked after too many failed OTP attempts', 'OtpAdapter.consume', undefined, {userId: user.id});
      throw new AccountLockedError(this.lockoutPolicy.lockoutMinutes);
    }
  }

  private equalsConstantTime(a: string, b: string): boolean {
    const left = Buffer.from(a);
    const right = Buffer.from(b);
    return left.length === right.length && timingSafeEqual(left, right);
  }
}

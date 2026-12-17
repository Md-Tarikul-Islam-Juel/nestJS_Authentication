import {Inject, Injectable} from '@nestjs/common';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {ResendOtpCommand} from '../commands/resend-otp.command';
import {OTP_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {OtpSentResult} from '../types/auth-results.type';
import {Email} from '../../domain/value-objects/email.vo';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';

/**
 * Send a fresh OTP. Unknown and locked accounts get the same response without an email (no account enumeration).
 */
@Injectable()
export class ResendOtpUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(OTP_PORT) private readonly otp: OtpPort,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort
  ) {}

  async execute(command: ResendOtpCommand): Promise<OtpSentResult> {
    const user = await this.userRepository.findByEmail(Email.create(command.email));

    // Unknown and locked accounts get the same response, without an email, so this endpoint
    // reveals neither which emails have accounts nor which are locked. A locked user still
    // gets AccountLockedError where it matters: when they submit an OTP (OtpPort.consume).
    if (user && !user.isLocked(this.clock.now())) {
      await this.otp.send(user.email.getValue());
    }

    return {otpExpiresInMinutes: this.otp.expiresInMinutes};
  }
}

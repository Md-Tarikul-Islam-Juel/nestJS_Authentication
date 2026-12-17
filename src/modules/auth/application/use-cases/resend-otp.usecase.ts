import {Inject, Injectable} from '@nestjs/common';
import {AccountLockedError} from '../../domain/errors/account-locked.error';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {ResendOtpCommand} from '../commands/resend-otp.command';
import {OTP_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {OtpSentResult} from '../types/auth-results.type';

/**
 * Send a fresh OTP. Unknown emails get the same response without an email (no account enumeration).
 */
@Injectable()
export class ResendOtpUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(OTP_PORT) private readonly otp: OtpPort
  ) {}

  async execute(command: ResendOtpCommand): Promise<OtpSentResult> {
    const user = await this.userRepository.findByEmailString(command.email);

    if (user?.isLocked() && user.accountLockedUntil) {
      throw new AccountLockedError(Math.ceil((user.accountLockedUntil.getTime() - Date.now()) / 60_000));
    }
    if (user) {
      await this.otp.send(user.email.getValue());
    }

    return {otpExpiresInMinutes: this.otp.expiresInMinutes};
  }
}

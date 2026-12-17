import {Inject, Injectable} from '@nestjs/common';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {ForgetPasswordCommand} from '../commands/forget-password.command';
import {OTP_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {OtpSentResult} from '../types/auth-results.type';
import {Email} from '../../domain/value-objects/email.vo';

/**
 * Step 1 of password recovery: email a one-time code. The user finishes with ResetPasswordUseCase.
 * Unknown emails get the same response without an email (no account enumeration).
 */
@Injectable()
export class ForgetPasswordUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(OTP_PORT) private readonly otp: OtpPort
  ) {}

  async execute(command: ForgetPasswordCommand): Promise<OtpSentResult> {
    const user = await this.userRepository.findByEmail(Email.create(command.email));

    if (user) {
      await this.otp.send(user.email.getValue());
    }

    return {otpExpiresInMinutes: this.otp.expiresInMinutes};
  }
}

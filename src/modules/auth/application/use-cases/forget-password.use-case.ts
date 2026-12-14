import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {EmailServiceError} from '../../domain/errors/email-service-error.error';
import type {EmailServicePort} from '../../domain/ports/email.service.port';
import type {OtpGeneratorPort} from '../../domain/ports/otp-generator.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {ForgetPasswordCommand} from '../commands/forget-password.command';
import {EMAIL_SERVICE_PORT, LOGGER_PORT, OTP_GENERATOR_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import {OtpService} from '../services/otp.service';
import type {OtpSentResult} from '../types/auth-results.type';

/**
 * Step 1 of password recovery: email a one-time code. The user finishes with ResetPasswordUseCase.
 * Unknown emails get the same response without an email, so the endpoint doesn't reveal which accounts exist.
 */
@Injectable()
export class ForgetPasswordUseCase {
  private readonly otpExpireTime: number;

  constructor(
    configService: ConfigService,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(OTP_GENERATOR_PORT) private readonly otpGenerator: OtpGeneratorPort,
    @Inject(EMAIL_SERVICE_PORT) private readonly emailService: EmailServicePort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort,
    private readonly otpService: OtpService
  ) {
    this.otpExpireTime = configService.getOrThrow<number>('authConfig.otp.otpExpireTime');
  }

  async execute(command: ForgetPasswordCommand): Promise<OtpSentResult> {
    const user = await this.userRepository.findByEmailString(command.email);

    if (user) {
      await this.sendResetOtp(user.email.getValue());
    } else {
      this.logger.info('Password reset requested for unknown email', 'ForgetPasswordUseCase');
    }

    return {
      success: true,
      message: AUTH_MESSAGES.OTP_EMAIL_SENT,
      data: {otp: {timeout: this.otpExpireTime, unit: 'mins'}}
    };
  }

  private async sendResetOtp(email: string): Promise<void> {
    const otp = this.otpGenerator.generate(6);
    await this.otpService.storeOtp(email, otp, this.otpExpireTime);

    try {
      await this.emailService.sendOtpEmail(email, otp, this.otpExpireTime);
    } catch {
      throw new EmailServiceError(AUTH_MESSAGES.FAILED_TO_SEND_OTP_EMAIL);
    }
  }
}

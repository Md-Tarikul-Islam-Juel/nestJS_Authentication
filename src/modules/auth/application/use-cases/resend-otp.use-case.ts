import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { AUTH_MESSAGES } from '../../../_shared/constants';
import { AccountLockedError } from '../../domain/errors/account-locked.error';
import type { EmailServicePort } from '../../domain/ports/email.service.port';
import { ResendOtpCommand } from '../commands/resend-otp.command';
import { EMAIL_SERVICE_PORT } from '../di-tokens';
import { OTP_GENERATOR_PORT } from '../di-tokens';
import type { OtpGeneratorPort } from '../../domain/ports/otp-generator.port';
import { OtpService } from '../services/otp.service';
import { UserService } from '../services/user.service';
import type { OtpSentResult } from '../types/auth-results.type';

@Injectable()
export class ResendOtpUseCase {
  private readonly otpExpireTime: number;

  constructor(
    private readonly configService: ConfigService,
    private readonly userService: UserService,
    private readonly otpService: OtpService,
    @Inject(EMAIL_SERVICE_PORT)
    private readonly emailService: EmailServicePort,
    @Inject(OTP_GENERATOR_PORT) private readonly otpGenerator: OtpGeneratorPort
  ) {
    this.otpExpireTime = this.configService.get<number>('authConfig.otp.otpExpireTime') ?? 5;
  }

  async execute(command: ResendOtpCommand): Promise<OtpSentResult> {
    const existingUser = await this.userService.findUserByEmail(command.email);

    if (existingUser?.accountLockedUntil && new Date() < existingUser.accountLockedUntil) {
      const remainingLockTime = Math.round((existingUser.accountLockedUntil.getTime() - Date.now()) / 60000);
      throw new AccountLockedError(remainingLockTime);
    }

    return this.sendOtp(command.email);
  }

  private async sendOtp(email: string): Promise<OtpSentResult> {
    const otp = this.otpGenerator.generate(6);
    await this.otpService.storeOtp(email, otp, this.otpExpireTime);
    await this.emailService.sendOtpEmail(email, otp, this.otpExpireTime);

    return {
      success: true,
      message: AUTH_MESSAGES.OTP_EMAIL_SENT,
      data: {
        otp: {
          timeout: this.otpExpireTime,
          unit: 'mins'
        }
      }
    };
  }
}

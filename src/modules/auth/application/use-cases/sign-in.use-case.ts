import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {InvalidCredentialsError} from '../../domain/errors/invalid-credentials.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import type {EmailServicePort} from '../../domain/ports/email.service.port';
import type {OtpGeneratorPort} from '../../domain/ports/otp-generator.port';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {SignInCommand} from '../commands/sign-in.command';
import {EMAIL_SERVICE_PORT, LOGGER_PORT, OTP_GENERATOR_PORT, PASSWORD_HASHER_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import {UserMapper} from '../mappers/user.mapper';
import {LastActivityTrackService} from '../services/last-activity-track.service';
import {OtpService} from '../services/otp.service';
import {SessionTokenService} from '../services/session-token.service';
import type {SignInResult} from '../types/auth-results.type';

/**
 * Email + password sign-in.
 * MFA users get an emailed OTP instead of tokens and finish through VerifyOtpUseCase.
 */
@Injectable()
export class SignInUseCase {
  private readonly otpExpireTime: number;

  constructor(
    configService: ConfigService,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    @Inject(OTP_GENERATOR_PORT) private readonly otpGenerator: OtpGeneratorPort,
    @Inject(EMAIL_SERVICE_PORT) private readonly emailService: EmailServicePort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort,
    private readonly otpService: OtpService,
    private readonly sessionTokens: SessionTokenService,
    private readonly lastActivity: LastActivityTrackService
  ) {
    this.otpExpireTime = configService.getOrThrow<number>('authConfig.otp.otpExpireTime');
  }

  async execute(command: SignInCommand): Promise<SignInResult> {
    const user = await this.userRepository.findByEmailString(command.email);
    if (!user) {
      // Same error as a wrong password, so sign-in doesn't reveal which emails have accounts
      throw new InvalidCredentialsError();
    }

    const passwordMatches = await this.passwordHasher.compare(command.password, user.getPassword().getHashedValue());
    if (!passwordMatches) {
      this.logger.warn('Sign-in failed: wrong password', 'SignInUseCase', undefined, {userId: user.id});
      throw new InvalidCredentialsError();
    }
    if (!user.verified) {
      throw new UserNotVerifiedError(user.email.getValue());
    }

    await this.lastActivity.updateLastActivityInDB(user.id);

    if (user.mfaEnabled) {
      await this.sendMfaOtp(user.email.getValue());
      return {
        success: true,
        message: 'Please check your email for a verification code to complete sign-in.',
        mfa: {enabled: true, type: 'email'}
      };
    }

    const tokens = await this.sessionTokens.startSession(user);
    return {
      success: true,
      message: AUTH_MESSAGES.SIGNIN_SUCCESSFUL,
      tokens,
      data: {user: UserMapper.toSignInResponse(user)}
    };
  }

  private async sendMfaOtp(email: string): Promise<void> {
    const otp = this.otpGenerator.generate(6);
    await this.otpService.storeOtp(email, otp, this.otpExpireTime);
    await this.emailService.sendOtpEmail(email, otp, this.otpExpireTime);
  }
}

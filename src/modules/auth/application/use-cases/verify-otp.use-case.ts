import {Inject, Injectable} from '@nestjs/common';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {InvalidOtpError} from '../../domain/errors/invalid-otp.error';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {VerifyOtpCommand} from '../commands/verify-otp.command';
import {USER_REPOSITORY_PORT} from '../di-tokens';
import {UserMapper} from '../mappers/user.mapper';
import {LastActivityTrackService} from '../services/last-activity-track.service';
import {OtpService} from '../services/otp.service';
import {SessionTokenService} from '../services/session-token.service';
import type {SignInResult} from '../types/auth-results.type';

/**
 * Verify an emailed OTP (sign-up verification or MFA sign-in), mark the user verified and sign them in.
 */
@Injectable()
export class VerifyOtpUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    private readonly otpService: OtpService,
    private readonly sessionTokens: SessionTokenService,
    private readonly lastActivity: LastActivityTrackService
  ) {}

  async execute(command: VerifyOtpCommand): Promise<SignInResult> {
    const user = await this.userRepository.findByEmailString(command.email);
    if (!user) {
      // Same error as a wrong OTP, so the endpoint doesn't reveal which emails have accounts
      throw new InvalidOtpError();
    }

    // Checks lockout, counts failed attempts, throws InvalidOtpError / AccountLockedError
    await this.otpService.verifyOtp(command.email, command.otp);
    // Single use
    await this.otpService.deleteOtp(command.email);

    if (!user.verified) {
      await this.userRepository.updateVerificationStatus(user.id, true);
    }
    await this.lastActivity.updateLastActivityInDB(user.id);

    const tokens = await this.sessionTokens.startSession(user);
    return {
      success: true,
      message: AUTH_MESSAGES.OTP_AUTHORIZED,
      tokens,
      data: {user: UserMapper.toSignInResponse(user)}
    };
  }
}

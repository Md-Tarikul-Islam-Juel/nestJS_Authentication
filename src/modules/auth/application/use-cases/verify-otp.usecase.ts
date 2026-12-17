import {Inject, Injectable} from '@nestjs/common';
import {InvalidOtpError} from '../../domain/errors/invalid-otp.error';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {VerifyOtpCommand} from '../commands/verify-otp.command';
import {OTP_PORT, SESSION_TOKENS_PORT, USER_ACTIVITY_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {UserActivityPort} from '../../domain/ports/user-activity.port';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {SessionTokensPort} from '../../domain/ports/session-tokens.port';
import type {SessionResult} from '../types/auth-results.type';

/**
 * Verify an emailed OTP (sign-up verification or MFA sign-in), mark the user verified and sign them in.
 */
@Injectable()
export class VerifyOtpUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(OTP_PORT) private readonly otp: OtpPort,
    @Inject(SESSION_TOKENS_PORT) private readonly sessionTokens: SessionTokensPort,
    @Inject(USER_ACTIVITY_PORT) private readonly userActivity: UserActivityPort
  ) {}

  async execute(command: VerifyOtpCommand): Promise<SessionResult> {
    const user = await this.userRepository.findByEmailString(command.email);
    if (!user) {
      // Same error as a wrong OTP, so the endpoint doesn't reveal which emails have accounts
      throw new InvalidOtpError();
    }

    // Lock check, constant-time compare, single-use consume; failures count toward a lockout
    await this.otp.consume(user, command.otp);

    if (!user.verified) {
      await this.userRepository.updateVerificationStatus(user.id, true);
    }
    await this.userActivity.record(user.id);

    const verifiedUser = user.verified ? user : user.markAsVerified();
    const tokens = await this.sessionTokens.startSession(verifiedUser);
    return {user: verifiedUser, tokens};
  }
}

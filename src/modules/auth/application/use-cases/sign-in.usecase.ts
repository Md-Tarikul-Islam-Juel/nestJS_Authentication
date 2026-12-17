import {Inject, Injectable} from '@nestjs/common';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {InvalidCredentialsError} from '../../domain/errors/invalid-credentials.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {SignInCommand} from '../commands/sign-in.command';
import {LOGGER_PORT, OTP_PORT, PASSWORD_HASHER_PORT, SESSION_TOKENS_PORT, USER_ACTIVITY_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {SessionTokensPort} from '../../domain/ports/session-tokens.port';
import type {UserActivityPort} from '../../domain/ports/user-activity.port';
import type {SignInResult} from '../types/auth-results.type';
import {Email} from '../../domain/value-objects/email.vo';

/**
 * Email + password sign-in.
 * MFA users get an emailed OTP instead of tokens and finish through VerifyOtpUseCase.
 */
@Injectable()
export class SignInUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort,
    @Inject(OTP_PORT) private readonly otp: OtpPort,
    @Inject(SESSION_TOKENS_PORT) private readonly sessionTokens: SessionTokensPort,
    @Inject(USER_ACTIVITY_PORT) private readonly userActivity: UserActivityPort
  ) {}

  async execute(command: SignInCommand): Promise<SignInResult> {
    const user = await this.userRepository.findByEmail(Email.create(command.email));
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
      throw new UserNotVerifiedError();
    }

    await this.userActivity.record(user.id);

    if (user.mfaEnabled) {
      await this.otp.send(user.email.getValue());
      return {kind: 'mfa-required', user, otpExpiresInMinutes: this.otp.expiresInMinutes};
    }

    const tokens = await this.sessionTokens.startSession(user);
    return {kind: 'session', user, tokens};
  }
}

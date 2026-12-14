import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {InvalidOtpError} from '../../domain/errors/invalid-otp.error';
import type {JtiAllowlistPort} from '../../domain/ports/jti-allowlist.port';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserSessionIndexPort} from '../../domain/ports/user-session-index.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {ResetPasswordCommand} from '../commands/reset-password.command';
import {JTI_ALLOWLIST_PORT, PASSWORD_HASHER_PORT, USER_REPOSITORY_PORT, USER_SESSION_INDEX_PORT} from '../di-tokens';
import {OtpService} from '../services/otp.service';
import type {PasswordUpdatedResult} from '../types/auth-results.type';

/**
 * Forgotten password: verify the OTP sent by `forget-password`, set the new password,
 * then sign the user out everywhere (whoever had the old password loses access).
 */
@Injectable()
export class ResetPasswordUseCase {
  private readonly saltRounds: number;

  constructor(
    configService: ConfigService,
    private readonly otpService: OtpService,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    @Inject(USER_SESSION_INDEX_PORT) private readonly userSessionIndex: UserSessionIndexPort,
    @Inject(JTI_ALLOWLIST_PORT) private readonly jtiAllowlist: JtiAllowlistPort
  ) {
    this.saltRounds = configService.getOrThrow<number>('authConfig.bcryptSaltRounds');
  }

  async execute(command: ResetPasswordCommand): Promise<PasswordUpdatedResult> {
    const user = await this.userRepository.findByEmailString(command.email);
    if (!user) {
      // Same error as a wrong OTP, so the endpoint doesn't reveal which emails have accounts
      throw new InvalidOtpError();
    }

    // Checks lockout, counts failed attempts, throws InvalidOtpError / AccountLockedError
    await this.otpService.verifyOtp(command.email, command.otp);
    // Single use: consume the OTP before anything else can reuse it
    await this.otpService.deleteOtp(command.email);

    const newHash = await this.passwordHasher.hash(command.newPassword, this.saltRounds);
    await this.userRepository.updatePassword(user.id, newHash);
    await this.userSessionIndex.revokeAll(user.id, sid => this.jtiAllowlist.getSessionJtiKey(sid));

    return {success: true, message: AUTH_MESSAGES.PASSWORD_UPDATED};
  }
}

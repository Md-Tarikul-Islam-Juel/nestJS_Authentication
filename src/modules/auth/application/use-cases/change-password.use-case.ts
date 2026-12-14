import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {InvalidCredentialsError} from '../../domain/errors/invalid-credentials.error';
import {UserNotFoundError} from '../../domain/errors/user-not-found.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {ChangePasswordCommand} from '../commands/change-password.command';
import {PASSWORD_HASHER_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {PasswordUpdatedResult} from '../types/auth-results.type';

/**
 * A logged-in user changes their password.
 * Requires the current password; a forgotten password goes through ResetPasswordUseCase instead.
 */
@Injectable()
export class ChangePasswordUseCase {
  private readonly saltRounds: number;

  constructor(
    configService: ConfigService,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort
  ) {
    this.saltRounds = configService.getOrThrow<number>('authConfig.bcryptSaltRounds');
  }

  async execute(command: ChangePasswordCommand): Promise<PasswordUpdatedResult> {
    const user = await this.userRepository.findById(command.userId);
    if (!user) {
      throw new UserNotFoundError();
    }
    if (!user.verified) {
      throw new UserNotVerifiedError();
    }

    const currentHash = user.getPassword().getHashedValue();
    const currentPasswordMatches = await this.passwordHasher.compare(command.currentPassword, currentHash);
    if (!currentPasswordMatches || command.newPassword === command.currentPassword) {
      throw new InvalidCredentialsError();
    }

    const newHash = await this.passwordHasher.hash(command.newPassword, this.saltRounds);
    await this.userRepository.updatePassword(user.id, newHash);

    return {success: true, message: AUTH_MESSAGES.PASSWORD_UPDATED};
  }
}

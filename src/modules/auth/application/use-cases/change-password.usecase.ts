import {Inject, Injectable} from '@nestjs/common';
import {OUTBOX_PORT} from '@common/events/di-tokens';
import type {OutboxPort} from '@common/events/outbox.port';
import {UNIT_OF_WORK_PORT} from '@common/persistence/uow/di-tokens';
import type {UnitOfWorkPort} from '@common/persistence/uow/uow.port';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import {InvalidCredentialsError} from '../../domain/errors/invalid-credentials.error';
import {UserNotFoundError} from '../../domain/errors/user-not-found.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import {AuthEvents} from '../../domain/events/auth.events';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {Password} from '../../domain/value-objects/password.vo';
import {ChangePasswordCommand} from '../commands/change-password.command';
import {PASSWORD_HASHER_PORT, USER_REPOSITORY_PORT} from '../di-tokens';

/**
 * A logged-in user changes their password.
 * Requires the current password; a forgotten password goes through ResetPasswordUseCase instead.
 */
@Injectable()
export class ChangePasswordUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    @Inject(UNIT_OF_WORK_PORT) private readonly uow: UnitOfWorkPort,
    @Inject(OUTBOX_PORT) private readonly outbox: OutboxPort,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort
  ) {}

  async execute(command: ChangePasswordCommand): Promise<void> {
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

    const now = this.clock.now();
    const updated = user.changePassword(Password.create(await this.passwordHasher.hash(command.newPassword)), now);

    await this.uow.withTransaction(async tx => {
      await this.userRepository.withTx(tx).update(updated);
      await this.outbox.add([AuthEvents.passwordChanged(user.id, now)], tx);
    });
  }
}

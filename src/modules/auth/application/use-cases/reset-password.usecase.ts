import {Inject, Injectable} from '@nestjs/common';
import {OUTBOX_PORT} from '@common/events/di-tokens';
import type {OutboxPort} from '@common/events/outbox.port';
import {UNIT_OF_WORK_PORT} from '@common/persistence/uow/di-tokens';
import type {UnitOfWorkPort} from '@common/persistence/uow/uow.port';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import {InvalidOtpError} from '../../domain/errors/invalid-otp.error';
import {AuthEvents} from '../../domain/events/auth.events';
import type {JtiAllowlistPort} from '../../domain/ports/jti-allowlist.port';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserSessionIndexPort} from '../../domain/ports/user-session-index.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {Email} from '../../domain/value-objects/email.vo';
import {OtpCode} from '../../domain/value-objects/otp-code.vo';
import {Password} from '../../domain/value-objects/password.vo';
import {ResetPasswordCommand} from '../commands/reset-password.command';
import {JTI_ALLOWLIST_PORT, OTP_PORT, PASSWORD_HASHER_PORT, USER_REPOSITORY_PORT, USER_SESSION_INDEX_PORT} from '../di-tokens';

/**
 * Forgotten password: verify the OTP sent by `forget-password`, set the new password,
 * then sign the user out everywhere (whoever had the old password loses access).
 */
@Injectable()
export class ResetPasswordUseCase {
  constructor(
    @Inject(OTP_PORT) private readonly otp: OtpPort,
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    @Inject(USER_SESSION_INDEX_PORT) private readonly userSessionIndex: UserSessionIndexPort,
    @Inject(JTI_ALLOWLIST_PORT) private readonly jtiAllowlist: JtiAllowlistPort,
    @Inject(UNIT_OF_WORK_PORT) private readonly uow: UnitOfWorkPort,
    @Inject(OUTBOX_PORT) private readonly outbox: OutboxPort,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort
  ) {}

  async execute(command: ResetPasswordCommand): Promise<void> {
    const user = await this.userRepository.findByEmail(Email.create(command.email));
    if (!user) {
      // Same error as a wrong OTP, so the endpoint doesn't reveal which emails have accounts
      throw new InvalidOtpError();
    }

    // Lock check, constant-time compare, single-use consume; failures count toward a lockout
    await this.otp.consume(user, OtpCode.create(command.otp));

    const now = this.clock.now();
    const updated = user.changePassword(Password.create(await this.passwordHasher.hash(command.newPassword)), now);

    await this.uow.withTransaction(async tx => {
      await this.userRepository.withTx(tx).update(updated);
      await this.outbox.add([AuthEvents.passwordReset(user.id, now)], tx);
    });
    await this.userSessionIndex.revokeAll(user.id, sid => this.jtiAllowlist.getSessionJtiKey(sid));
  }
}

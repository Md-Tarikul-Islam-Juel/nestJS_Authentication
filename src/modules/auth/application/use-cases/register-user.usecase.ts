import {Inject, Injectable} from '@nestjs/common';
import {OUTBOX_PORT} from '@common/events/di-tokens';
import type {OutboxPort} from '@common/events/outbox.port';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {UNIT_OF_WORK_PORT} from '@common/persistence/uow/di-tokens';
import type {UnitOfWorkPort} from '@common/persistence/uow/uow.port';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import {nextSnowflakeId} from '@common/utils/snowflake.util';
import {LoginSource} from '../../domain/enums/login-source.enum';
import {EmailAlreadyExistsError} from '../../domain/errors/email-already-exists.error';
import {AuthEvents} from '../../domain/events/auth.events';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {PasswordHasherPort} from '../../domain/ports/password-hasher.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {Email} from '../../domain/value-objects/email.vo';
import {RegisterUserCommand} from '../commands/register-user.command';
import {LOGGER_PORT, OTP_PORT, PASSWORD_HASHER_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {RegisterResult} from '../types/auth-results.type';

/**
 * Create (or refresh) an unverified user and email a verification OTP.
 * The user row and the UserRegistered event are written in one transaction.
 * Sending the OTP is best-effort: if it fails the user is still registered and can use resend-otp.
 * (The OTP itself never goes into the outbox — it is a secret.)
 */
@Injectable()
export class RegisterUserUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(PASSWORD_HASHER_PORT) private readonly passwordHasher: PasswordHasherPort,
    @Inject(UNIT_OF_WORK_PORT) private readonly uow: UnitOfWorkPort,
    @Inject(OUTBOX_PORT) private readonly outbox: OutboxPort,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort,
    @Inject(OTP_PORT) private readonly otp: OtpPort
  ) {}

  async execute(command: RegisterUserCommand): Promise<RegisterResult> {
    const existingUser = await this.userRepository.findByEmail(Email.create(command.email));
    if (existingUser?.verified) {
      throw new EmailAlreadyExistsError();
    }

    const passwordHash = await this.passwordHasher.hash(command.password);

    const user = await this.uow.withTransaction(async tx => {
      const pending = await this.userRepository.withTx(tx).upsertPendingUser({
        id: nextSnowflakeId(), // used only if a new row is created
        email: command.email,
        passwordHash,
        firstName: command.firstName,
        lastName: command.lastName,
        loginSource: LoginSource.DEFAULT,
        mfaEnabled: command.mfaEnabled ?? false
      });
      await this.outbox.add([AuthEvents.userRegistered(pending.id, this.clock.now())], tx);
      return pending;
    });

    try {
      await this.otp.send(user.email.getValue());
    } catch (error) {
      this.logger.warn('Registered, but the verification OTP could not be sent', 'RegisterUserUseCase', undefined, {
        userId: user.id,
        error: error instanceof Error ? error.message : String(error)
      });
    }

    return {user, otpExpiresInMinutes: this.otp.expiresInMinutes};
  }
}

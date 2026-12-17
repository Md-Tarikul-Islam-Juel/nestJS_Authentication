import {Inject, Injectable} from '@nestjs/common';
import {OUTBOX_PORT} from '@common/events/di-tokens';
import type {OutboxPort} from '@common/events/outbox.port';
import {UNIT_OF_WORK_PORT} from '@common/persistence/uow/di-tokens';
import type {UnitOfWorkPort} from '@common/persistence/uow/uow.port';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import {InvalidOtpError} from '../../domain/errors/invalid-otp.error';
import {AuthEvents} from '../../domain/events/auth.events';
import type {OtpPort} from '../../domain/ports/otp.port';
import type {SessionTokensPort} from '../../domain/ports/session-tokens.port';
import type {UserActivityPort} from '../../domain/ports/user-activity.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {Email} from '../../domain/value-objects/email.vo';
import {OtpCode} from '../../domain/value-objects/otp-code.vo';
import {VerifyOtpCommand} from '../commands/verify-otp.command';
import {OTP_PORT, SESSION_TOKENS_PORT, USER_ACTIVITY_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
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
    @Inject(USER_ACTIVITY_PORT) private readonly userActivity: UserActivityPort,
    @Inject(UNIT_OF_WORK_PORT) private readonly uow: UnitOfWorkPort,
    @Inject(OUTBOX_PORT) private readonly outbox: OutboxPort,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort
  ) {}

  async execute(command: VerifyOtpCommand): Promise<SessionResult> {
    const user = await this.userRepository.findByEmail(Email.create(command.email));
    if (!user) {
      // Same error as a wrong OTP, so the endpoint doesn't reveal which emails have accounts
      throw new InvalidOtpError();
    }

    // Lock check, constant-time compare, single-use consume; failures count toward a lockout
    await this.otp.consume(user, OtpCode.create(command.otp));

    let signedInUser = user;
    if (!user.verified) {
      const now = this.clock.now();
      signedInUser = user.markAsVerified(now);
      await this.uow.withTransaction(async tx => {
        await this.userRepository.withTx(tx).update(signedInUser);
        await this.outbox.add([AuthEvents.userVerified(user.id, now)], tx);
      });
    }
    await this.userActivity.record(user.id);

    const tokens = await this.sessionTokens.startSession(signedInUser);
    return {user: signedInUser, tokens};
  }
}

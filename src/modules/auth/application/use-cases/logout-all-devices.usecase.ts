import {Inject, Injectable} from '@nestjs/common';
import {OUTBOX_PORT} from '@common/events/di-tokens';
import type {OutboxPort} from '@common/events/outbox.port';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import {UserNotFoundError} from '../../domain/errors/user-not-found.error';
import {AuthEvents} from '../../domain/events/auth.events';
import type {JtiAllowlistPort} from '../../domain/ports/jti-allowlist.port';
import type {UserSessionIndexPort} from '../../domain/ports/user-session-index.port';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {LogoutAllDevicesCommand} from '../commands/logout-all-devices.command';
import {JTI_ALLOWLIST_PORT, USER_REPOSITORY_PORT, USER_SESSION_INDEX_PORT} from '../di-tokens';

/**
 * Revoke every session of a user (all refresh-token JTIs in the allowlist).
 */
@Injectable()
export class LogoutAllDevicesUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(JTI_ALLOWLIST_PORT) private readonly jtiAllowlist: JtiAllowlistPort,
    @Inject(USER_SESSION_INDEX_PORT) private readonly userSessionIndex: UserSessionIndexPort,
    @Inject(OUTBOX_PORT) private readonly outbox: OutboxPort,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort
  ) {}

  async execute(command: LogoutAllDevicesCommand): Promise<void> {
    // Verify user exists and is not soft-deleted
    const user = await this.userRepository.findById(command.userId);
    if (!user) {
      throw new UserNotFoundError();
    }

    const revoked = await this.userSessionIndex.revokeAll(command.userId, sid => this.jtiAllowlist.getSessionJtiKey(sid));
    // Sessions live in Redis (no shared transaction), so the event is recorded right after the revoke
    await this.outbox.add([AuthEvents.allSessionsRevoked(user.id, revoked, this.clock.now())]);
  }
}

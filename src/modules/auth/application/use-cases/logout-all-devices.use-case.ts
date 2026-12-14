import { Inject, Injectable } from '@nestjs/common';
import { UserNotFoundError } from '../../domain/errors/user-not-found.error';
import type { JtiAllowlistPort } from '../../domain/ports/jti-allowlist.port';
import type { UserSessionIndexPort } from '../../domain/ports/user-session-index.port';
import type { UserRepositoryPort } from '../../domain/ports/user.repository.port';
import { LogoutAllDevicesCommand } from '../commands/logout-all-devices.command';
import { JTI_ALLOWLIST_PORT, USER_REPOSITORY_PORT, USER_SESSION_INDEX_PORT } from '../di-tokens';
import type { LogoutResult } from '../types/auth-results.type';

/**
 * Revoke every session of a user (all refresh-token JTIs in the allowlist).
 */
@Injectable()
export class LogoutAllDevicesUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT)
    private readonly userRepository: UserRepositoryPort,
    @Inject(JTI_ALLOWLIST_PORT)
    private readonly jtiAllowlist: JtiAllowlistPort,
    @Inject(USER_SESSION_INDEX_PORT)
    private readonly userSessionIndex: UserSessionIndexPort
  ) {}

  async execute(command: LogoutAllDevicesCommand): Promise<LogoutResult> {
    // Verify user exists and is not soft-deleted
    const user = await this.userRepository.findById(command.userId);
    if (!user) {
      throw new UserNotFoundError();
    }

    const revoked = await this.userSessionIndex.revokeAll(command.userId, sid => this.jtiAllowlist.getSessionJtiKey(sid));

    return {
      success: true,
      message: revoked > 0 ? 'Logged out from all devices.' : 'No active sessions found.'
    };
  }
}

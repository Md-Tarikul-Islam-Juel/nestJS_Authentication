import { Inject, Injectable } from '@nestjs/common';
import { UserNotFoundError } from '../../domain/errors/user-not-found.error';
import type { JtiAllowlistPort } from '../../domain/ports/jti-allowlist.port';
import type { UserSessionIndexPort } from '../../domain/ports/user-session-index.port';
import type { UserRepositoryPort } from '../../domain/ports/user.repository.port';
import { JTI_ALLOWLIST_PORT, USER_REPOSITORY_PORT, USER_SESSION_INDEX_PORT } from '../di-tokens';

/**
 * Logout Service
 * Application layer service for logout operations
 * Following Clean Architecture: depends only on domain ports
 */
@Injectable()
export class LogoutService {
  constructor(
    @Inject(USER_REPOSITORY_PORT)
    private readonly userRepository: UserRepositoryPort,
    @Inject(JTI_ALLOWLIST_PORT)
    private readonly jtiAllowlist: JtiAllowlistPort,
    @Inject(USER_SESSION_INDEX_PORT)
    private readonly userSessionIndex: UserSessionIndexPort
  ) {}

  async logoutFromAllDevices(userId: number): Promise<string> {
    // Verify user exists and is not soft-deleted
    const user = await this.userRepository.findById(userId);

    if (!user) {
      throw new UserNotFoundError();
    }

    // Revoke all sessions for this user by clearing every allowlisted JTI
    const revoked = await this.userSessionIndex.revokeAll(userId, sid => this.jtiAllowlist.getSessionJtiKey(sid));

    return revoked > 0 ? 'Logged out from all devices.' : 'No active sessions found.';
  }
}

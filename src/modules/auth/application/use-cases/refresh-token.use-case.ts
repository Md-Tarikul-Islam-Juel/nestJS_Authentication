import {Inject, Injectable} from '@nestjs/common';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {InvalidTokenError} from '../../domain/errors/invalid-token.error';
import {UserNotFoundError} from '../../domain/errors/user-not-found.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {RefreshTokenCommand} from '../commands/refresh-token.command';
import {USER_REPOSITORY_PORT} from '../di-tokens';
import {SessionTokenService} from '../services/session-token.service';
import type {RefreshTokenResult} from '../types/auth-results.type';

/**
 * Exchange a refresh token for a new access + refresh token pair (rotation: each refresh token works once).
 */
@Injectable()
export class RefreshTokenUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    private readonly sessionTokens: SessionTokenService
  ) {}

  async execute(command: RefreshTokenCommand): Promise<RefreshTokenResult> {
    if (!command.sid || !command.jti) {
      throw new InvalidTokenError();
    }

    const user = await this.userRepository.findById(command.userId);
    if (!user) {
      throw new UserNotFoundError();
    }
    if (!user.verified) {
      throw new UserNotVerifiedError();
    }

    const tokens = await this.sessionTokens.rotateSession(user, command.sid, command.jti);
    return {success: true, message: AUTH_MESSAGES.TOKENS_GENERATED, tokens};
  }
}

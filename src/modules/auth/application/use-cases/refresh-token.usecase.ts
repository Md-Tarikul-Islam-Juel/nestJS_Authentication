import {Inject, Injectable} from '@nestjs/common';
import {InvalidTokenError} from '../../domain/errors/invalid-token.error';
import {UserNotFoundError} from '../../domain/errors/user-not-found.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import type {UserRepositoryPort} from '../../domain/ports/user.repository.port';
import {RefreshTokenCommand} from '../commands/refresh-token.command';
import {SESSION_TOKENS_PORT, USER_REPOSITORY_PORT} from '../di-tokens';
import type {SessionTokensPort} from '../../domain/ports/session-tokens.port';
import type {Tokens} from '../../domain/ports/jwt-service.port';
import {asJti, asSessionId} from '../../domain/value-objects/session-ids';

/**
 * Exchange a refresh token for a new access + refresh token pair (rotation: each refresh token works once).
 */
@Injectable()
export class RefreshTokenUseCase {
  constructor(
    @Inject(USER_REPOSITORY_PORT) private readonly userRepository: UserRepositoryPort,
    @Inject(SESSION_TOKENS_PORT) private readonly sessionTokens: SessionTokensPort
  ) {}

  async execute(command: RefreshTokenCommand): Promise<Tokens> {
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

    return this.sessionTokens.rotateSession(user, asSessionId(command.sid), asJti(command.jti));
  }
}

import {Inject, Injectable} from '@nestjs/common';
import {durationToSeconds} from '@common/utils/duration';
import authConfig, {type AuthConfig} from '@config/auth.config';
import {JTI_ALLOWLIST_PORT, JTI_GENERATOR_PORT, JWT_SERVICE_PORT, USER_SESSION_INDEX_PORT} from '../../application/di-tokens';
import type {User} from '../../domain/entities/user.entity';
import {InvalidTokenError} from '../../domain/errors/invalid-token.error';
import type {JtiAllowlistPort} from '../../domain/ports/jti-allowlist.port';
import type {JtiGeneratorPort} from '../../domain/ports/jti-generator.port';
import type {JwtServicePort, TokenConfig, Tokens} from '../../domain/ports/jwt-service.port';
import type {SessionTokensPort} from '../../domain/ports/session-tokens.port';
import type {UserSessionIndexPort} from '../../domain/ports/user-session-index.port';
import type {Jti, SessionId} from '../../domain/value-objects/session-ids';
import {createTokenConfig} from '../jwt/token-config.factory';

/**
 * SessionTokensPort over JWT/JWE + the Redis jti allowlist + the per-user session index.
 * The token payload holds only `id` (decimal string), `email`, `sid`, `jti`.
 */
@Injectable()
export class SessionTokensAdapter implements SessionTokensPort {
  private readonly tokenConfig: TokenConfig;
  private readonly refreshTtlSeconds: number;

  constructor(
    @Inject(authConfig.KEY) config: AuthConfig,
    @Inject(JWT_SERVICE_PORT) private readonly jwtService: JwtServicePort,
    @Inject(JTI_GENERATOR_PORT) private readonly jtiGenerator: JtiGeneratorPort,
    @Inject(JTI_ALLOWLIST_PORT) private readonly jtiAllowlist: JtiAllowlistPort,
    @Inject(USER_SESSION_INDEX_PORT) private readonly userSessionIndex: UserSessionIndexPort
  ) {
    this.tokenConfig = createTokenConfig(config);
    this.refreshTtlSeconds = durationToSeconds(this.tokenConfig.jweJwtRefreshTokenExpireTime);
  }

  async startSession(user: User): Promise<Tokens> {
    const sessionId = this.jtiGenerator.generateSessionId();
    const jti = this.jtiGenerator.generateJti();

    await this.jtiAllowlist.setCurrentJtiForSession(sessionId, jti, this.refreshTtlSeconds);
    try {
      // Index the session so logout-all can find it; an unindexed session could never be revoked
      await this.userSessionIndex.addSession(user.id, sessionId, this.refreshTtlSeconds);
    } catch (error) {
      await this.jtiAllowlist.revokeSession(sessionId);
      throw error;
    }

    return this.signTokens(user, sessionId, jti);
  }

  async rotateSession(user: User, sessionId: SessionId, presentedJti: Jti): Promise<Tokens> {
    const nextJti = this.jtiGenerator.generateJti();

    const rotated = await this.jtiAllowlist.rotateIfMatches(sessionId, presentedJti, nextJti, this.refreshTtlSeconds);
    if (!rotated) {
      throw new InvalidTokenError();
    }

    return this.signTokens(user, sessionId, nextJti);
  }

  private signTokens(user: User, sessionId: SessionId, jti: Jti): Promise<Tokens> {
    return this.jwtService.generateTokens({id: user.id.toString(), email: user.email.getValue(), sid: sessionId, jti}, this.tokenConfig);
  }
}

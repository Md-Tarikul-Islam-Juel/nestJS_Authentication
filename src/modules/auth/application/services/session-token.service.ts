import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {durationToSeconds} from '@common/utils/duration';
import type {User} from '../../domain/entities/user.entity';
import {InvalidTokenError} from '../../domain/errors/invalid-token.error';
import type {JtiAllowlistPort} from '../../domain/ports/jti-allowlist.port';
import type {JtiGeneratorPort} from '../../domain/ports/jti-generator.port';
import type {JwtServicePort, TokenConfig, Tokens} from '../../domain/ports/jwt-service.port';
import type {UserSessionIndexPort} from '../../domain/ports/user-session-index.port';
import {JTI_ALLOWLIST_PORT, JTI_GENERATOR_PORT, JWT_SERVICE_PORT, USER_SESSION_INDEX_PORT} from '../di-tokens';
import {createTokenConfig} from '../use-cases/token-config.factory';

/**
 * Issues and rotates session tokens. Shared by sign-in, OTP sign-in, OAuth sign-in and refresh.
 *
 * Every session gets a `sid` (indexed per user, for logout-all) and a refresh `jti` kept in a Redis
 * allowlist, so each refresh token works once. The token payload holds only `id`, `email`, `sid`, `jti`.
 */
@Injectable()
export class SessionTokenService {
  private readonly tokenConfig: TokenConfig;
  private readonly refreshTtlSeconds: number;

  constructor(
    configService: ConfigService,
    @Inject(JWT_SERVICE_PORT) private readonly jwtService: JwtServicePort,
    @Inject(JTI_GENERATOR_PORT) private readonly jtiGenerator: JtiGeneratorPort,
    @Inject(JTI_ALLOWLIST_PORT) private readonly jtiAllowlist: JtiAllowlistPort,
    @Inject(USER_SESSION_INDEX_PORT) private readonly userSessionIndex: UserSessionIndexPort
  ) {
    this.tokenConfig = createTokenConfig(configService);
    this.refreshTtlSeconds = durationToSeconds(this.tokenConfig.jweJwtRefreshTokenExpireTime);
  }

  /** Start a new session for the user and issue its access + refresh tokens. */
  async startSession(user: User): Promise<Tokens> {
    const sessionId = this.jtiGenerator.generateSessionId();
    const jti = this.jtiGenerator.generateJti();

    await this.jtiAllowlist.setCurrentJtiForSession(sessionId, jti, this.refreshTtlSeconds);
    await this.userSessionIndex.addSession(user.id, sessionId, this.refreshTtlSeconds);

    return this.signTokens(user, sessionId, jti);
  }

  /** Rotate the refresh token of an existing session. A reused or revoked refresh token throws InvalidTokenError. */
  async rotateSession(user: User, sessionId: string, presentedJti: string): Promise<Tokens> {
    const nextJti = this.jtiGenerator.generateJti();

    const rotated = await this.jtiAllowlist.rotateIfMatches(sessionId, presentedJti, nextJti, this.refreshTtlSeconds);
    if (!rotated) {
      throw new InvalidTokenError();
    }

    return this.signTokens(user, sessionId, nextJti);
  }

  private signTokens(user: User, sessionId: string, jti: string): Promise<Tokens> {
    return this.jwtService.generateTokens({id: user.id.toString(), email: user.email.getValue(), sid: sessionId, jti}, this.tokenConfig);
  }
}

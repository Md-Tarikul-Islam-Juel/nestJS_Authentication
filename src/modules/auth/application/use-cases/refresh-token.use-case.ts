import {Inject, Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {JTI_ALLOWLIST_PORT, JTI_GENERATOR_PORT, JWT_SERVICE_PORT} from '../di-tokens';
import {AUTH_MESSAGES} from '@modules/_shared/constants';
import {InvalidTokenError} from '../../domain/errors/invalid-token.error';
import {UserNotFoundError} from '../../domain/errors/user-not-found.error';
import {UserNotVerifiedError} from '../../domain/errors/user-not-verified.error';
import {CommonAuthService} from '../services/common-auth.service';
import {UserService} from '../services/user.service';
import {createTokenConfig} from './token-config.factory';
import {RefreshTokenCommand} from '../commands/refresh-token.command';
import type {RefreshTokenResult} from '../types/auth-results.type';

import type {JtiAllowlistPort} from '../../domain/ports/jti-allowlist.port';
import type {JtiGeneratorPort} from '../../domain/ports/jti-generator.port';
import type {JwtServicePort, TokenConfig, Tokens} from '../../domain/ports/jwt-service.port';
import {durationToSeconds} from '@common/utils/duration';
@Injectable()
export class RefreshTokenUseCase {
  private readonly tokenConfig: TokenConfig;

  constructor(
    private readonly configService: ConfigService,
    private readonly userService: UserService,
    @Inject(JWT_SERVICE_PORT)
    private readonly jwtService: JwtServicePort,
    private readonly commonAuthService: CommonAuthService,
    @Inject(JTI_GENERATOR_PORT) private readonly jtiProvider: JtiGeneratorPort,
    @Inject(JTI_ALLOWLIST_PORT) private readonly jtiAllowlist: JtiAllowlistPort
  ) {
    this.tokenConfig = createTokenConfig(this.configService);
  }

  async execute(command: RefreshTokenCommand): Promise<RefreshTokenResult> {
    const existingUser = await this.userService.findUserByEmail(command.email);

    if (!existingUser) {
      throw new UserNotFoundError(command.email);
    }

    // Verify user is verified before generating new tokens
    if (!existingUser.verified) {
      throw new UserNotVerifiedError(command.email);
    }

    const sanitizedUserDataForToken = this.commonAuthService.sanitizeForToken(existingUser, ['password']);

    // Rotate JTI: ensure presented jti matches allowlist, then swap to a new jti
    const refreshTtlSeconds = durationToSeconds(this.tokenConfig.jweJwtRefreshTokenExpireTime);
    const presentedSid = command.sid;
    const presentedJti = command.jti;
    if (!presentedSid || !presentedJti) {
      throw new InvalidTokenError();
    }
    const nextJti = this.jtiProvider.generateJti();

    const ok = await this.jtiAllowlist.rotateIfMatches(presentedSid, presentedJti, nextJti, refreshTtlSeconds);
    if (!ok) {
      throw new InvalidTokenError();
    }

    const tokens: Tokens = await this.jwtService.generateTokens({...sanitizedUserDataForToken, sid: presentedSid, jti: nextJti}, this.tokenConfig);

    return {
      success: true,
      message: AUTH_MESSAGES.TOKENS_GENERATED,
      tokens: tokens
    };
  }
}

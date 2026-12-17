import type {AuthConfig} from '@config/auth.config';
import type {TokenConfig} from '../../domain/ports/jwt-service.port';

/** Token signing/encryption settings taken from the typed auth config. */
export function createTokenConfig(config: AuthConfig): TokenConfig {
  const {token} = config;
  return {
    useJwe: token.useJwe,
    jweAccessTokenSecretKey: token.jweAccessTokenSecretKey,
    jwtAccessTokenSecretKey: token.jwtAccessTokenSecretKey,
    jweJwtAccessTokenExpireTime: token.jweJwtAccessTokenExpireTime,
    jweRefreshTokenSecretKey: token.jweRefreshTokenSecretKey,
    jwtRefreshTokenSecretKey: token.jwtRefreshTokenSecretKey,
    jweJwtRefreshTokenExpireTime: token.jweJwtRefreshTokenExpireTime
  };
}

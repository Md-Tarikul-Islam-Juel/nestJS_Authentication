import {type ConfigService} from '@nestjs/config';
import type {TokenConfig} from '../../domain/ports/jwt-service.port';

export function createTokenConfig(configService: ConfigService): TokenConfig {
  return {
    useJwe: configService.getOrThrow<boolean>('authConfig.token.useJwe'),
    jweAccessTokenSecretKey: configService.getOrThrow<string>('authConfig.token.jweAccessTokenSecretKey'),
    jwtAccessTokenSecretKey: configService.getOrThrow<string>('authConfig.token.jwtAccessTokenSecretKey'),
    jweJwtAccessTokenExpireTime: configService.getOrThrow<string>('authConfig.token.jweJwtAccessTokenExpireTime'),
    jweRefreshTokenSecretKey: configService.getOrThrow<string>('authConfig.token.jweRefreshTokenSecretKey'),
    jwtRefreshTokenSecretKey: configService.getOrThrow<string>('authConfig.token.jwtRefreshTokenSecretKey'),
    jweJwtRefreshTokenExpireTime: configService.getOrThrow<string>('authConfig.token.jweJwtRefreshTokenExpireTime')
  };
}

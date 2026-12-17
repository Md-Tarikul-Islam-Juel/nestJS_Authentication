import {Inject, Injectable} from '@nestjs/common';
import {PassportStrategy} from '@nestjs/passport';
import type {Request} from 'express';
import {Profile, Strategy, VerifyCallback} from 'passport-google-oauth20';
import authConfig, {type AuthConfig} from '@config/auth.config';
import {requireOAuthSetting} from './oauth-config.util';
import {GoogleProfileMapper} from './oauth-profile.mapper';

@Injectable()
export class GoogleStrategy extends PassportStrategy(Strategy, 'google') {
  private readonly mapper = new GoogleProfileMapper();

  constructor(@Inject(authConfig.KEY) config: AuthConfig) {
    const google = config.oauth.google;
    super({
      clientID: requireOAuthSetting(google.clientId, 'GOOGLE_CLIENT_ID'),
      clientSecret: requireOAuthSetting(google.clientSecret, 'GOOGLE_CLIENT_SECRET'),
      callbackURL: requireOAuthSetting(google.callbackUrl, 'GOOGLE_CALLBACK_URL'),
      passReqToCallback: true,
      scope: ['email', 'profile', 'openid']
    });
  }

  async validate(_request: Request, _accessToken: string, _refreshToken: string, profile: Profile, done: VerifyCallback): Promise<void> {
    try {
      done(null, this.mapper.toOAuthUser(profile));
    } catch (error) {
      done(error as Error, false);
    }
  }
}

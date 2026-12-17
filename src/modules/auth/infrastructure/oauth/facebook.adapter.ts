import {Inject, Injectable} from '@nestjs/common';
import {PassportStrategy} from '@nestjs/passport';
import {Profile, Strategy} from 'passport-facebook';
import authConfig, {type AuthConfig} from '@config/auth.config';
import type {OAuthUser} from '../../application/types/auth.types';
import {requireOAuthSetting} from './oauth-config.util';
import {FacebookProfileMapper} from './oauth-profile.mapper';

@Injectable()
export class FacebookStrategy extends PassportStrategy(Strategy, 'facebook') {
  private readonly mapper = new FacebookProfileMapper();

  constructor(@Inject(authConfig.KEY) config: AuthConfig) {
    const facebook = config.oauth.facebook;
    super({
      clientID: requireOAuthSetting(facebook.clientId, 'FACEBOOK_CLIENT_ID'),
      clientSecret: requireOAuthSetting(facebook.clientSecret, 'FACEBOOK_CLIENT_SECRET'),
      callbackURL: requireOAuthSetting(facebook.callbackUrl, 'FACEBOOK_CALLBACK_URL'),
      profileFields: ['email', 'name']
    });
  }

  async validate(
    _accessToken: string,
    _refreshToken: string,
    profile: Profile,
    done: (error: unknown, user?: OAuthUser | false) => void
  ): Promise<void> {
    try {
      done(null, this.mapper.toOAuthUser(profile));
    } catch (error) {
      done(error, false);
    }
  }
}

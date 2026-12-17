import type {Profile as FacebookProfile} from 'passport-facebook';
import type {Profile as GoogleProfile} from 'passport-google-oauth20';
import type {OAuthUser} from '../../application/types/auth.types';
import {LoginSource} from '../../domain/enums/login-source.enum';

/**
 * Strategy: turns one provider's raw profile into the provider-neutral OAuthUser.
 * Adding a provider = one new mapper + one Passport strategy that delegates to it.
 */
export interface OAuthProfileMapper<TProfile> {
  readonly source: LoginSource;
  /** Throws when the profile can't identify a user (e.g. no email). */
  toOAuthUser(profile: TProfile): OAuthUser;
}

export class GoogleProfileMapper implements OAuthProfileMapper<GoogleProfile> {
  readonly source = LoginSource.GOOGLE;

  toOAuthUser(profile: GoogleProfile): OAuthUser {
    const email = profile.emails?.[0]?.value;
    if (!email) {
      throw new Error('Google account has no email');
    }
    return {
      authorizerId: profile.id,
      email,
      firstName: profile.name?.givenName,
      lastName: profile.name?.familyName,
      loginSource: this.source
    };
  }
}

export class FacebookProfileMapper implements OAuthProfileMapper<FacebookProfile> {
  readonly source = LoginSource.FACEBOOK;

  toOAuthUser(profile: FacebookProfile): OAuthUser {
    return {
      authorizerId: profile.id,
      firstName: profile.name?.givenName ?? '',
      lastName: profile.name?.familyName ?? '',
      // Facebook may not share an email; a stable synthetic address keyed by the Facebook id is used instead
      email: `${profile.id}@facebook.com`,
      loginSource: this.source
    };
  }
}

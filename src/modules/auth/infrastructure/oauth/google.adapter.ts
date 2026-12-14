import {Injectable} from '@nestjs/common';
import {ConfigService} from '@nestjs/config';
import {PassportStrategy} from '@nestjs/passport';
import type {Request} from 'express';
import {Profile, Strategy, VerifyCallback} from 'passport-google-oauth20';

@Injectable()
export class GoogleStrategy extends PassportStrategy(Strategy, 'google') {
  constructor(private readonly configService: ConfigService) {
    super({
      clientID: configService.getOrThrow<string>('GOOGLE_CLIENT_ID'),
      clientSecret: configService.getOrThrow<string>('GOOGLE_CLIENT_SECRET'),
      callbackURL: configService.getOrThrow<string>('GOOGLE_CALLBACK_URL'),
      passReqToCallback: true,
      scope: ['email', 'profile', 'openid']
    });
  }

  async validate(_request: Request, _accessToken: string, _refreshToken: string, profile: Profile, done: VerifyCallback): Promise<void> {
    try {
      const email = profile.emails?.[0]?.value;
      if (!email) {
        done(new Error('Google account has no email'), false);
        return;
      }
      const user = {
        authorizerId: profile.id,
        email,
        firstName: profile.name?.givenName,
        lastName: profile.name?.familyName,
        loginSource: 'google'
      };
      done(null, user);
    } catch (error) {
      done(error as Error, false);
    }
  }
}

import type {LoginSource} from '../../domain/enums/login-source.enum';
import type {OAuthUser} from '../types/auth.types';

/** Sign in (or sign up) with a verified profile from Google/Facebook. */
export class OAuthSignInCommand {
  private constructor(
    public readonly email: string,
    public readonly firstName: string | null,
    public readonly lastName: string | null,
    public readonly loginSource: LoginSource,
    public readonly authorizerId: string | null
  ) {}

  static fromInput(profile: OAuthUser): OAuthSignInCommand {
    return new OAuthSignInCommand(
      profile.email,
      profile.firstName || null,
      profile.lastName || null,
      profile.loginSource,
      profile.authorizerId ?? null
    );
  }
}

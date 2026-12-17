import type {LoginSource} from '../../domain/enums/login-source.enum';

/** Provider-neutral profile produced by the OAuth profile mappers (Google/Facebook). */
export interface OAuthUser {
  email: string;
  firstName?: string;
  lastName?: string;
  loginSource: LoginSource;
  authorizerId?: string;
}

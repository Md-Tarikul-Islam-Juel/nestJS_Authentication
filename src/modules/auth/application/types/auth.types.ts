/** Profile returned by the Google/Facebook passport strategies. */
export interface OAuthUser {
  email: string;
  firstName?: string;
  lastName?: string;
  loginSource?: string;
  authorizerId?: string;
}

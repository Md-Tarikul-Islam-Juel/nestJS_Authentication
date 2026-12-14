/**
 * Response shapes produced by the mappers. Response DTO classes in `interface/dto/response`
 * implement them for Swagger; the application layer never imports interface classes.
 * Ids are Snowflake decimal strings; dates are ISO-8601 UTC strings.
 */

export interface UserView {
  id: string;
  email: string;
  firstName: string;
  lastName: string;
  createdAt: string;
}

export interface TokensView {
  accessToken: string;
  refreshToken: string;
}

export interface SessionView {
  user: UserView;
  tokens: TokensView;
}

export interface SignInView {
  user: UserView;
  /** Present when a session was opened. */
  tokens?: TokensView;
  /** Present when the user has MFA: finish with verify-otp. */
  mfa?: {required: true; type: 'email'; otpExpiresInMinutes: number};
}

export interface RegisterView {
  user: UserView;
  otpExpiresInMinutes: number;
}

export interface OtpSentView {
  otpExpiresInMinutes: number;
}

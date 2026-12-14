/**
 * Application-layer input contracts.
 *
 * Commands and services accept these plain shapes instead of interface-layer
 * DTO classes. Validated DTOs from the HTTP/GraphQL layer satisfy them
 * structurally, keeping the dependency direction inward.
 */

export interface EmailInput {
  email: string;
}

export interface SignupInput extends EmailInput {
  password: string;
  firstName?: string;
  lastName?: string;
  mfaEnabled?: boolean;
}

export interface SignInInput extends EmailInput {
  password: string;
}

export interface OAuthInput extends EmailInput {
  firstName: string;
  lastName: string;
  mfaEnabled?: boolean;
}

export interface VerifyOtpInput extends EmailInput {
  otp: string;
}

/** Logged-in user changes their password; the current password is always required. */
export interface ChangePasswordInput {
  oldPassword: string;
  newPassword: string;
}

/** Forgotten password: the emailed OTP proves ownership of the account. */
export interface ResetPasswordInput extends EmailInput {
  otp: string;
  newPassword: string;
}

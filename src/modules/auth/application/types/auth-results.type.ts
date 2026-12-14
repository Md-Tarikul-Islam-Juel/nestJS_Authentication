import type {Tokens} from '../../domain/ports/jwt-service.port';

/**
 * Application-layer result contracts.
 *
 * Use cases return these plain shapes; the interface layer (HTTP/GraphQL DTOs)
 * is structurally compatible with them, so the application layer never depends
 * on presentation classes (Clean Architecture: dependencies point inward).
 */

export interface AuthUserResult {
  id: number;
  email: string;
  firstName: string;
  lastName: string;
  createdAt?: Date;
}

export interface OtpInfoResult {
  timeout: number;
  unit: string;
}

interface BaseResult {
  success: boolean;
  message: string;
}

export interface SignupResult extends BaseResult {
  data: {
    user: AuthUserResult;
    otp?: OtpInfoResult;
  };
}

export interface SignInResult extends BaseResult {
  tokens?: Tokens;
  data?: {
    user: AuthUserResult;
  };
  mfa?: {
    enabled: boolean;
    type: string;
  };
}

export interface OtpSentResult extends BaseResult {
  data: {
    otp: OtpInfoResult;
  };
}

/** Result of change-password and reset-password. */
export type PasswordUpdatedResult = BaseResult;

export type LogoutResult = BaseResult;

export interface RefreshTokenResult extends BaseResult {
  tokens: Tokens;
}

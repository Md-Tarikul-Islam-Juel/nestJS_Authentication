import type {User} from '../../domain/entities/user.entity';
import type {Tokens} from '../../domain/ports/jwt-service.port';

/**
 * What use cases return: domain entities plus the extra data an action produces.
 * Controllers turn them into response DTOs with the mappers in `application/mappers`.
 */

/** A signed-in session. */
export interface SessionResult {
  user: User;
  tokens: Tokens;
}

/** Sign-in either opens a session or (MFA users) sends an OTP to finish through verify-otp. */
export type SignInResult = ({kind: 'session'} & SessionResult) | {kind: 'mfa-required'; user: User; otpExpiresInMinutes: number};

/** Registration creates an unverified user and emails an OTP. */
export interface RegisterResult {
  user: User;
  otpExpiresInMinutes: number;
}

/** An OTP was (or, for unknown emails, appears to have been) sent. */
export interface OtpSentResult {
  otpExpiresInMinutes: number;
}

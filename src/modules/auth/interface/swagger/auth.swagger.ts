import {HttpStatus} from '@nestjs/common';
import {type ApiDocOptions} from '@common/swagger/decorators';
import {AUTH_ROUTES} from '@modules/_shared/constants';
import {ChangePasswordDto, ForgetPasswordDto, ResendDto, ResetPasswordDto, SigninDto, SignupDto, VerificationDto} from '../dto/request';
import {OtpSentResponseDto, RegisterResponseDto, SessionResponseDto, SignInResponseDto, TokensResponseDto} from '../dto/response';

/**
 * OpenAPI documentation for AuthController endpoints.
 * Kept out of the controller so routing logic stays readable.
 */
export const authSwagger = {
  signup: {
    summary: 'Sign up user',
    body: SignupDto,
    createdResponse: {description: 'User created (unverified); an OTP was emailed', type: RegisterResponseDto},
    responses: [
      {status: HttpStatus.CONFLICT, description: 'User already exist'},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  signin: {
    summary: 'Sign in user',
    body: SigninDto,
    okResponse: {description: 'Session opened, or MFA challenge (`mfa`) for MFA users', type: SignInResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Invalid credentials'},
      {status: HttpStatus.FORBIDDEN, description: 'Unverified user'},
      {status: HttpStatus.NOT_FOUND, description: 'User not found'},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  verificationOtp: {
    summary: 'Verify OTP',
    body: VerificationDto,
    okResponse: {description: 'OTP verified; session opened', type: SessionResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Invalid or expired OTP'},
      {status: HttpStatus.FORBIDDEN, description: 'Account temporarily locked after too many failed OTP attempts'},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  resend: {
    summary: 'Resend OTP email',
    body: ResendDto,
    description: 'Always returns the same response, whether or not the email has an account or the account is locked (no account enumeration). An email is sent only to active, unlocked accounts.',
    okResponse: {description: 'Request accepted; OTP emailed if the account can receive one', type: OtpSentResponseDto},
    responses: [
      {status: HttpStatus.SERVICE_UNAVAILABLE, description: 'OTP could not be stored or sent'},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  forgetPassword: {
    summary: 'Forget password OTP email send',
    description: `
      Password recovery steps:

      1. Call this endpoint to email a 6-digit OTP ({baseUrl}/auth/${AUTH_ROUTES.FORGET_PASSWORD}).
      2. Call Reset Password with the email, the OTP and the new password ({baseUrl}/auth/${AUTH_ROUTES.RESET_PASSWORD}).
         All existing sessions are signed out.
    `,
    body: ForgetPasswordDto,
    okResponse: {description: 'If the account exists, an OTP email was sent', type: OtpSentResponseDto},
    responses: [
      {status: HttpStatus.NOT_FOUND, description: 'User not found'},
      {status: HttpStatus.SERVICE_UNAVAILABLE, description: 'OTP email could not be sent'},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  resetPassword: {
    summary: 'Reset a forgotten password with the emailed OTP',
    description: 'Verifies the OTP from forget-password, sets the new password and signs the user out of every device.',
    body: ResetPasswordDto,
    noContentResponse: {description: 'Password reset; all sessions signed out'},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Invalid or expired OTP'},
      {status: HttpStatus.FORBIDDEN, description: 'Account temporarily locked after too many failed OTP attempts'},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  changePassword: {
    summary: 'Change password (logged-in user)',
    description: 'Requires the current password. For a forgotten password use reset-password.',
    bearerAuth: true,
    body: ChangePasswordDto,
    noContentResponse: {description: 'Password changed'},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Missing/invalid token, or old password wrong / reused'},
      {status: HttpStatus.FORBIDDEN, description: 'Unverified user'},
      {status: HttpStatus.NOT_FOUND, description: 'User not found'}
    ]
  },

  refreshToken: {
    summary: 'Refresh access token',
    description: 'Send the refresh token as `Authorization: Bearer <refreshToken>`. The refresh token is rotated on every call.',
    bearerAuth: true,
    okResponse: {description: 'New access + refresh token pair (refresh token rotated)', type: TokensResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Missing, invalid, revoked or reused refresh token'},
      {status: HttpStatus.FORBIDDEN, description: 'Unverified user'},
      {status: HttpStatus.NOT_FOUND, description: 'User not found'}
    ]
  },

  googleAuth: {
    summary: 'Start Google OAuth flow',
    description: 'Redirects to Google for authentication. Open in a browser; not callable from Swagger UI.',
    responses: [{status: HttpStatus.FOUND, description: 'Redirect to Google consent screen'}]
  },

  googleAuthRedirect: {
    summary: 'Google OAuth callback',
    description: 'Handles the callback after Google authentication.',
    okResponse: {description: 'Session opened', type: SessionResponseDto},
    responses: [{status: HttpStatus.UNAUTHORIZED, description: 'Authentication failed due to invalid or expired credentials.'}]
  },

  facebookAuth: {
    summary: 'Start Facebook OAuth flow',
    description: 'Redirects to Facebook for authentication. Open in a browser; not callable from Swagger UI.',
    responses: [{status: HttpStatus.FOUND, description: 'Redirect to Facebook consent screen'}]
  },

  facebookAuthRedirect: {
    summary: 'Facebook OAuth callback',
    description: 'Handles the callback after Facebook authentication.',
    okResponse: {description: 'Session opened', type: SessionResponseDto},
    responses: [{status: HttpStatus.UNAUTHORIZED, description: 'Authentication failed due to invalid or expired credentials.'}]
  },

  logout: {
    summary: 'Logout user from all devices',
    bearerAuth: true,
    noContentResponse: {description: 'All sessions revoked'},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Missing or invalid access token'},
      {status: HttpStatus.NOT_FOUND, description: 'User not found'}
    ]
  }
} satisfies Record<string, ApiDocOptions>;

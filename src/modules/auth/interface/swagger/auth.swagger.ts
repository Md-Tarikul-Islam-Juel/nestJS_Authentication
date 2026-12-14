import {HttpStatus} from '@nestjs/common';
import {type ApiDocOptions} from '@common/swagger/decorators';
import {AUTH_ROUTES} from '@modules/_shared/constants';
import {ChangePasswordDto, ForgetPasswordDto, ResendDto, ResetPasswordDto, SigninDto, SignupDto, VerificationDto} from '../dto/request';
import {
  ChangePasswordErrorResponseDto,
  ChangePasswordSuccessResponseDto,
  ChangePasswordUnverifiedResponseDto,
  ForgetPasswordErrorResponseDto,
  ForgetPasswordSuccessResponseDto,
  LogoutResponseDto,
  RefreshTokenSuccessResponseDto,
  ResendErrorResponseDto,
  ResendSuccessResponseDto,
  SigninSuccessResponseDto,
  SigninUnauthorizedResponseDto,
  SigninUserUnverifiedResponseDto,
  SignupSuccessResponseDto,
  SignupUserAlreadyExistResponseDto,
  VerificationErrorResponseDto
} from '../dto/response';

/**
 * OpenAPI documentation for AuthController endpoints.
 * Kept out of the controller so routing logic stays readable.
 */
export const authSwagger = {
  signup: {
    summary: 'Sign up user',
    body: SignupDto,
    createdResponse: {description: 'Sign up success', type: SignupSuccessResponseDto},
    responses: [
      {status: HttpStatus.CONFLICT, description: 'User already exist', type: SignupUserAlreadyExistResponseDto},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  signin: {
    summary: 'Sign in user',
    body: SigninDto,
    okResponse: {description: 'Sign in success', type: SigninSuccessResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Invalid credentials', type: SigninUnauthorizedResponseDto},
      {status: HttpStatus.FORBIDDEN, description: 'Unverified user', type: SigninUserUnverifiedResponseDto},
      {status: HttpStatus.NOT_FOUND, description: 'User not found'},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  verificationOtp: {
    summary: 'Verify OTP',
    body: VerificationDto,
    okResponse: {description: 'OTP verification success', type: SigninSuccessResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Invalid or expired OTP, or account locked', type: VerificationErrorResponseDto},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  resend: {
    summary: 'Resend OTP email',
    body: ResendDto,
    okResponse: {description: 'OTP email sent successfully', type: ResendSuccessResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Account locked', type: ResendErrorResponseDto},
      {status: HttpStatus.SERVICE_UNAVAILABLE, description: 'OTP could not be stored or sent', type: ResendErrorResponseDto},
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
    okResponse: {description: 'OTP email sent successfully', type: ForgetPasswordSuccessResponseDto},
    responses: [
      {status: HttpStatus.NOT_FOUND, description: 'User not found', type: ForgetPasswordErrorResponseDto},
      {status: HttpStatus.INTERNAL_SERVER_ERROR, description: 'OTP email sending failed', type: ForgetPasswordErrorResponseDto},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  resetPassword: {
    summary: 'Reset a forgotten password with the emailed OTP',
    description: 'Verifies the OTP from forget-password, sets the new password and signs the user out of every device.',
    body: ResetPasswordDto,
    okResponse: {description: 'Password reset successfully', type: ChangePasswordSuccessResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Invalid or expired OTP, or account locked'},
      {status: HttpStatus.TOO_MANY_REQUESTS, description: 'Rate limit exceeded'}
    ]
  },

  changePassword: {
    summary: 'Change password (logged-in user)',
    description: 'Requires the current password. For a forgotten password use reset-password.',
    bearerAuth: true,
    body: ChangePasswordDto,
    okResponse: {description: 'Password changed successfully', type: ChangePasswordSuccessResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Missing/invalid token, or old password wrong / reused', type: ChangePasswordErrorResponseDto},
      {status: HttpStatus.FORBIDDEN, description: 'Unverified user', type: ChangePasswordUnverifiedResponseDto},
      {status: HttpStatus.NOT_FOUND, description: 'User not found'}
    ]
  },

  refreshToken: {
    summary: 'Refresh access token',
    description: 'Send the refresh token as `Authorization: Bearer <refreshToken>`. The refresh token is rotated on every call.',
    bearerAuth: true,
    okResponse: {description: 'Access token refreshed successfully', type: RefreshTokenSuccessResponseDto},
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
    okResponse: {description: 'Authentication successful, returns user data and tokens', type: SigninSuccessResponseDto},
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
    okResponse: {description: 'Authentication successful, returns user data and tokens', type: SigninSuccessResponseDto},
    responses: [{status: HttpStatus.UNAUTHORIZED, description: 'Authentication failed due to invalid or expired credentials.'}]
  },

  logout: {
    summary: 'Logout user from all devices',
    bearerAuth: true,
    okResponse: {description: 'User logged out successfully', type: LogoutResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Missing or invalid access token'},
      {status: HttpStatus.NOT_FOUND, description: 'User not found'}
    ]
  }
} satisfies Record<string, ApiDocOptions>;

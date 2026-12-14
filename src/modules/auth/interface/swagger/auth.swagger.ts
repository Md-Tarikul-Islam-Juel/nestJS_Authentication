import { HttpStatus } from '@nestjs/common';
import { ApiDocOptions } from '../../../../common/swagger/decorators';
import { AUTH_ROUTES } from '../../../_shared/constants';
import {
  ChangePasswordDto,
  ForgetPasswordDto,
  ResendDto,
  SigninDto,
  SignupDto,
  VerificationDto
} from '../dto/request';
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
      {status: HttpStatus.CONFLICT, description: 'User already exist', type: SignupUserAlreadyExistResponseDto}
    ]
  },

  signin: {
    summary: 'Sign in user',
    body: SigninDto,
    okResponse: {description: 'Sign in success', type: SigninSuccessResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Unauthorized access', type: SigninUnauthorizedResponseDto},
      {status: HttpStatus.FORBIDDEN, description: 'Unverified user', type: SigninUserUnverifiedResponseDto}
    ]
  },

  verificationOtp: {
    summary: 'Verify OTP',
    body: VerificationDto,
    okResponse: {description: 'OTP verification success', type: SigninSuccessResponseDto},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'OTP verification failed', type: VerificationErrorResponseDto}
    ]
  },

  resend: {
    summary: 'Resend OTP email',
    body: ResendDto,
    okResponse: {description: 'OTP email sent successfully', type: ResendSuccessResponseDto},
    responses: [
      {status: HttpStatus.BAD_REQUEST, description: 'OTP email sending failed', type: ResendErrorResponseDto}
    ]
  },

  forgetPassword: {
    summary: 'Forget password OTP email send',
    description: `
      Password recovery steps:

      1. Call the Forget Password API to sent OTP via email({baseUrl}/auth/${AUTH_ROUTES.FORGET_PASSWORD}).
      2. Verify the user's identity by entering the OTP received via email({baseUrl}/auth/${AUTH_ROUTES.VERIFY_OTP}).
      3. Call the Change Password API to reset the password, providing the newPassword field in request body({baseUrl}/auth/${AUTH_ROUTES.CHANGE_PASSWORD}).
    `,
    body: ForgetPasswordDto,
    okResponse: {description: 'OTP email sent successfully', type: ForgetPasswordSuccessResponseDto},
    responses: [
      {status: HttpStatus.BAD_REQUEST, description: 'OTP email sending failed', type: ForgetPasswordErrorResponseDto}
    ]
  },

  changePassword: {
    summary: 'Change user password',
    description: `
      1) For forget password only newPassword is required
      2) For change password oldPassword & newPassword both fields are required
    `,
    body: ChangePasswordDto,
    okResponse: {description: 'Password changed successfully', type: ChangePasswordSuccessResponseDto},
    responses: [
      {status: HttpStatus.BAD_REQUEST, description: 'Failed to change password', type: ChangePasswordErrorResponseDto},
      {status: HttpStatus.FORBIDDEN, description: 'Unverified user', type: ChangePasswordUnverifiedResponseDto}
    ]
  },

  refreshToken: {
    summary: 'Refresh access token',
    okResponse: {description: 'Access token refreshed successfully', type: RefreshTokenSuccessResponseDto}
  },

  googleAuth: {
    summary: 'Start Google OAuth flow',
    description: 'Redirects to Google for authentication. This is handled externally by Google OAuth services.',
    okResponse: {description: 'Initiates Google OAuth flow'}
  },

  googleAuthRedirect: {
    summary: 'Google OAuth callback',
    description: 'Handles the callback after Google authentication.',
    okResponse: {description: 'Authentication successful, returns user data and tokens'},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Authentication failed due to invalid or expired credentials.'}
    ]
  },

  facebookAuth: {
    summary: 'Start Facebook OAuth flow',
    description: 'Redirects to Facebook for authentication. This is handled externally by Facebook OAuth services.',
    okResponse: {description: 'Initiates Facebook OAuth flow'}
  },

  facebookAuthRedirect: {
    summary: 'Facebook OAuth callback',
    description: 'Handles the callback after Facebook authentication.',
    okResponse: {description: 'Authentication successful, returns user data and tokens'},
    responses: [
      {status: HttpStatus.UNAUTHORIZED, description: 'Authentication failed due to invalid or expired credentials.'}
    ]
  },

  logout: {
    summary: 'Logout user from all devices',
    okResponse: {description: 'User logged out successfully', type: LogoutResponseDto},
    responses: [{status: HttpStatus.UNAUTHORIZED, description: 'Unauthorized access'}]
  }
} satisfies Record<string, ApiDocOptions>;

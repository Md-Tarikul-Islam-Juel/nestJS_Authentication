export const AUTH_ROUTES = {
  BASE: 'auth',
  SIGNUP: 'signup',
  SIGNIN: 'signin',
  RESEND_OTP: 'resend',
  VERIFY_OTP: 'verify',
  FORGET_PASSWORD: 'forget-password',
  CHANGE_PASSWORD: 'change-password',
  RESET_PASSWORD: 'reset-password',
  REFRESH_TOKEN: 'refresh-token',
  LOGOUT_ALL: 'logout-all',
  GOOGLE: 'google',
  GOOGLE_CALLBACK: 'google/callback',
  FACEBOOK: 'facebook',
  FACEBOOK_CALLBACK: 'facebook/callback'
} as const;

/** Messages still used in logs and domain errors (API responses are DTOs / RFC 9457 now). */
export const AUTH_MESSAGES = {
  USER_ALREADY_EXISTS: 'User already exists',
  FAILED_TO_SEND_OTP_EMAIL: 'Failed to send OTP email'
} as const;

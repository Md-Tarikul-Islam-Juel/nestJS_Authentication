/**
 * Email Service Port
 * Domain layer abstraction for email operations
 */
export interface EmailServicePort {
  /**
   * Send OTP email to user
   * @param email - Recipient email address
   * @param otp - One-time password code
   * @param expireTime - OTP expiration time in minutes
   */
  sendOtpEmail(email: string, otp: string, expireTime: number): Promise<void>;
}

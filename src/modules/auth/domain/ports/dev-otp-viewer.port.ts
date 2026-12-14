/**
 * OTP record stored for the development OTP viewer.
 */
export interface OtpRecord {
  email: string;
  otp: string;
  createdAt: string;
  expiresAt: string;
}

/**
 * Dev OTP Viewer Port
 * Stores issued OTPs so developers can read them without a real mailbox.
 * Only bound in development.
 */
export interface DevOtpViewerPort {
  storeOtp(email: string, otp: string, expirationMinutes: number): Promise<void>;
  getAllOtps(): Promise<OtpRecord[]>;
  clearAll(): Promise<void>;
}

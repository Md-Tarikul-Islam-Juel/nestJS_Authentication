import {InvalidOtpError} from '../errors/invalid-otp.error';

const OTP_PATTERN = /^\d{6}$/;

/** A six-digit one-time passcode as typed by the user. */
export class OtpCode {
  static readonly LENGTH = 6;

  private constructor(private readonly value: string) {}

  /** Throws InvalidOtpError (401) unless `value` is exactly six digits. */
  static create(value: string): OtpCode {
    if (!OTP_PATTERN.test(value)) {
      throw new InvalidOtpError();
    }
    return new OtpCode(value);
  }

  getValue(): string {
    return this.value;
  }
}

import type {ResetPasswordInput} from '../types/auth-inputs.type';

/** A user who forgot their password sets a new one, proven by the emailed OTP. */
export class ResetPasswordCommand {
  private constructor(
    readonly email: string,
    readonly otp: string,
    readonly newPassword: string
  ) {}

  static fromInput(input: ResetPasswordInput): ResetPasswordCommand {
    return new ResetPasswordCommand(input.email, input.otp, input.newPassword);
  }
}

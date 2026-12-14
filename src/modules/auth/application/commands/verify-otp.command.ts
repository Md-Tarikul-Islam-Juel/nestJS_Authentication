import type {VerifyOtpInput} from '../types/auth-inputs.type';
export class VerifyOtpCommand {
  private constructor(
    public readonly email: string,
    public readonly otp: string
  ) {}

  static fromInput(input: VerifyOtpInput): VerifyOtpCommand {
    return new VerifyOtpCommand(input.email, input.otp);
  }
}

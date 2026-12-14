
import type { EmailInput } from '../types/auth-inputs.type';
export class ResendOtpCommand {
  constructor(public readonly email: string) {}

  static fromInput(input: EmailInput): ResendOtpCommand {
    return new ResendOtpCommand(input.email);
  }
}

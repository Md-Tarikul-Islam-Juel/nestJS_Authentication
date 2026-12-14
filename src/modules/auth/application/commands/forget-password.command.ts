import type {EmailInput} from '../types/auth-inputs.type';
export class ForgetPasswordCommand {
  private constructor(public readonly email: string) {}

  static fromInput(input: EmailInput): ForgetPasswordCommand {
    return new ForgetPasswordCommand(input.email);
  }
}

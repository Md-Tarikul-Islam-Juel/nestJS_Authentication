import type {SignInInput} from '../types/auth-inputs.type';
export class SignInCommand {
  private constructor(
    public readonly email: string,
    public readonly password: string
  ) {}

  static fromInput(input: SignInInput): SignInCommand {
    return new SignInCommand(input.email, input.password);
  }
}

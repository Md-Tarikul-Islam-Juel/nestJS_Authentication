import type {SignupInput} from '../types/auth-inputs.type';
export class RegisterUserCommand {
  private constructor(
    public readonly email: string,
    public readonly password: string,
    public readonly firstName?: string,
    public readonly lastName?: string,
    public readonly mfaEnabled?: boolean
  ) {}

  static fromInput(input: SignupInput): RegisterUserCommand {
    return new RegisterUserCommand(input.email, input.password, input.firstName, input.lastName, input.mfaEnabled);
  }
}

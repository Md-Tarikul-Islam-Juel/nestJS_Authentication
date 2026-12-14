
import type { ChangePasswordInput } from '../types/auth-inputs.type';
export class ChangePasswordCommand {
  constructor(
    public readonly userId: number,
    public readonly email: string,
    public readonly oldPassword?: string,
    public readonly newPassword: string = '',
    public readonly isForgetPassword: boolean = false
  ) {}

  static fromInput(input: ChangePasswordInput, userId: number, email: string, isForgetPassword: boolean): ChangePasswordCommand {
    return new ChangePasswordCommand(userId, email, input.oldPassword, input.newPassword, isForgetPassword);
  }
}

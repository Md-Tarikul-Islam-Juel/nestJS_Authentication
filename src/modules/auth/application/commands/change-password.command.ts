import type {ChangePasswordInput} from '../types/auth-inputs.type';

/** A logged-in user changes their own password. */
export class ChangePasswordCommand {
  private constructor(
    readonly userId: number,
    readonly currentPassword: string,
    readonly newPassword: string
  ) {}

  static fromInput(input: ChangePasswordInput, userId: number): ChangePasswordCommand {
    return new ChangePasswordCommand(userId, input.oldPassword, input.newPassword);
  }
}

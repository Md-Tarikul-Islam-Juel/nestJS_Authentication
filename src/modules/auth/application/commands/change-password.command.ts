import type {ChangePasswordInput} from '../types/auth-inputs.type';

/** A logged-in user changes their own password. */
export class ChangePasswordCommand {
  private constructor(
    readonly userId: bigint,
    readonly currentPassword: string,
    readonly newPassword: string
  ) {}

  static fromInput(input: ChangePasswordInput, userId: bigint): ChangePasswordCommand {
    return new ChangePasswordCommand(userId, input.oldPassword, input.newPassword);
  }
}

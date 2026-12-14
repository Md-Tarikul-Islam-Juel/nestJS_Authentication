/** Revoke every session of the given user. */
export class LogoutAllDevicesCommand {
  private constructor(public readonly userId: bigint) {}

  static fromInput(input: {userId: bigint}): LogoutAllDevicesCommand {
    return new LogoutAllDevicesCommand(input.userId);
  }
}

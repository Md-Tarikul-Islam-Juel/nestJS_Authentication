export class LogoutAllDevicesCommand {
  private constructor(public readonly userId: number) {}

  static forUser(userId: number): LogoutAllDevicesCommand {
    return new LogoutAllDevicesCommand(userId);
  }
}

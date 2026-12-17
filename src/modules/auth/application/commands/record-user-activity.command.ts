/** The authenticated user made a request. */
export class RecordUserActivityCommand {
  private constructor(public readonly userId: bigint) {}

  static fromInput(input: {userId: bigint}): RecordUserActivityCommand {
    return new RecordUserActivityCommand(input.userId);
  }
}

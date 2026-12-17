import {Inject, Injectable} from '@nestjs/common';
import type {UserActivityPort} from '../../domain/ports/user-activity.port';
import {RecordUserActivityCommand} from '../commands/record-user-activity.command';
import {USER_ACTIVITY_PORT} from '../di-tokens';

/** Mark the user as active now (called for every authenticated request by the activity interceptor). */
@Injectable()
export class RecordUserActivityUseCase {
  constructor(@Inject(USER_ACTIVITY_PORT) private readonly userActivity: UserActivityPort) {}

  async execute(command: RecordUserActivityCommand): Promise<void> {
    await this.userActivity.record(command.userId);
  }
}

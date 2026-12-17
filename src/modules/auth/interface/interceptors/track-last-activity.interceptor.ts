import {type CallHandler, type ExecutionContext, Injectable, type NestInterceptor} from '@nestjs/common';
import type {Request} from 'express';
import type {Observable} from 'rxjs';
import {isValidSnowflakeId} from '@common/utils/snowflake.util';
import {RecordUserActivityCommand} from '../../application/commands/record-user-activity.command';
import {AuthService} from '../../application/services/auth.service';

/**
 * Records "last seen" for authenticated requests. Fire-and-forget: never delays or fails the request
 * (the activity adapter is best-effort and a no-op when tracking is disabled).
 */
@Injectable()
export class TrackLastActivityInterceptor implements NestInterceptor {
  constructor(private readonly authService: AuthService) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const userId = this.userIdOf(context.switchToHttp().getRequest<Request>());
    if (userId !== null) {
      void this.authService.recordActivity(RecordUserActivityCommand.fromInput({userId}));
    }
    return next.handle();
  }

  /** Token ids are decimal strings (Snowflake); tokens issued earlier may still carry a number. */
  private userIdOf(request: Request): bigint | null {
    const raw = (request.user as {id?: unknown} | undefined)?.id;
    const id = typeof raw === 'string' || typeof raw === 'number' ? String(raw) : null;
    return id !== null && isValidSnowflakeId(id) ? BigInt(id) : null;
  }
}

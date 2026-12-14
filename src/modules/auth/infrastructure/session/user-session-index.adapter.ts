import { Injectable } from '@nestjs/common';
import { UserSessionIndexService } from '../../../../platform/redis/user-session-index.service';
import { UserSessionIndexPort } from '../../domain/ports/user-session-index.port';

@Injectable()
export class UserSessionIndexAdapter implements UserSessionIndexPort {
  constructor(private readonly userSessionIndexService: UserSessionIndexService) {}

  addSession(userId: number, sessionId: string, ttlSeconds: number): Promise<void> {
    return this.userSessionIndexService.addSession(userId, sessionId, ttlSeconds);
  }

  listSessions(userId: number): Promise<string[]> {
    return this.userSessionIndexService.listSessions(userId);
  }

  getAllSessions(userId: number): Promise<string[]> {
    return this.userSessionIndexService.getAllSessions(userId);
  }

  removeSession(userId: number, sessionId: string): Promise<void> {
    return this.userSessionIndexService.removeSession(userId, sessionId);
  }

  revokeAll(userId: number, allowlistKeyForSid: (sid: string) => string): Promise<number> {
    return this.userSessionIndexService.revokeAll(userId, allowlistKeyForSid);
  }
}

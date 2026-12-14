import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { RedisService } from '../../../../platform/redis/redis.service';
import { UserSessionIndexPort } from '../../domain/ports/user-session-index.port';

/**
 * Redis-backed index of a user's active sessions (one key per session, with TTL).
 */
@Injectable()
export class UserSessionIndexAdapter implements UserSessionIndexPort {
  constructor(
    private readonly configService: ConfigService,
    private readonly redis: RedisService
  ) {}

  async addSession(userId: number, sessionId: string, ttlSeconds: number): Promise<void> {
    await this.redis.set(this.memberKey(userId, sessionId), '1', ttlSeconds);
  }

  async listSessions(userId: number): Promise<string[]> {
    const keys = await this.redis.keys(this.memberKey(userId, '*'));
    return keys.map(k => k.substring(k.lastIndexOf(':') + 1));
  }

  getAllSessions(userId: number): Promise<string[]> {
    return this.listSessions(userId);
  }

  async removeSession(userId: number, sessionId: string): Promise<void> {
    await this.redis.del(this.memberKey(userId, sessionId));
  }

  async revokeAll(userId: number, allowlistKeyForSid: (sid: string) => string): Promise<number> {
    const sids = await this.listSessions(userId);
    for (const sid of sids) {
      await this.redis.del(allowlistKeyForSid(sid));
      await this.removeSession(userId, sid);
    }
    return sids.length;
  }

  private memberKey(userId: number, sessionId: string): string {
    const prefix = this.configService.get<string>('authConfig.token.redis.prefix') || 'auth:';
    return `${prefix}user:${userId}:session:${sessionId}`;
  }
}

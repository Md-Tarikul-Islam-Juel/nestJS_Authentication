import {Inject, Injectable} from '@nestjs/common';
import authConfig, {type AuthConfig} from '@config/auth.config';
import {RedisService} from '@platform/redis/redis.service';
import type {UserSessionIndexPort} from '../../domain/ports/user-session-index.port';
import {asSessionId, type SessionId} from '../../domain/value-objects/session-ids';

/**
 * Redis-backed index of a user's active sessions (one key per session, with TTL).
 */
@Injectable()
export class UserSessionIndexAdapter implements UserSessionIndexPort {
  private readonly keyPrefix: string;

  constructor(
    @Inject(authConfig.KEY) config: AuthConfig,
    private readonly redis: RedisService
  ) {
    this.keyPrefix = config.token.redis.prefix || 'auth:';
  }

  async addSession(userId: bigint, sessionId: SessionId, ttlSeconds: number): Promise<void> {
    await this.redis.set(this.memberKey(userId, sessionId), '1', ttlSeconds);
  }

  async listSessions(userId: bigint): Promise<SessionId[]> {
    const keys = await this.redis.scan(this.memberKey(userId, '*')); // throws on failure: revoke-all must never silently skip sessions
    return keys.map(k => k.substring(k.lastIndexOf(':') + 1)).filter(sid => sid.length > 0).map(asSessionId);
  }

  getAllSessions(userId: bigint): Promise<SessionId[]> {
    return this.listSessions(userId);
  }

  async removeSession(userId: bigint, sessionId: SessionId): Promise<void> {
    await this.redis.del(this.memberKey(userId, sessionId));
  }

  async revokeAll(userId: bigint, allowlistKeyForSid: (sid: SessionId) => string): Promise<number> {
    const sids = await this.listSessions(userId);
    for (const sid of sids) {
      await this.redis.del(allowlistKeyForSid(sid));
      await this.removeSession(userId, sid);
    }
    return sids.length;
  }

  private memberKey(userId: bigint, sessionId: string): string {
    return `${this.keyPrefix}user:${userId}:session:${sessionId}`;
  }
}

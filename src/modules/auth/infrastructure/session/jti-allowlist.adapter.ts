import {Inject, Injectable} from '@nestjs/common';
import authConfig, {type AuthConfig} from '@config/auth.config';
import {RedisService} from '@platform/redis/redis.service';
import type {JtiAllowlistPort} from '../../domain/ports/jti-allowlist.port';
import type {Jti, SessionId} from '../../domain/value-objects/session-ids';

/**
 * Redis-backed refresh-token JTI allowlist (one current JTI per session).
 */
@Injectable()
export class JtiAllowlistAdapter implements JtiAllowlistPort {
  private readonly keyPrefix: string;

  constructor(
    @Inject(authConfig.KEY) config: AuthConfig,
    private readonly redis: RedisService
  ) {
    this.keyPrefix = config.token.redis.prefix || 'auth:';
  }

  async setCurrentJtiForSession(sessionId: SessionId, jti: Jti, ttlSeconds: number): Promise<void> {
    await this.redis.set(this.getSessionJtiKey(sessionId), jti, ttlSeconds);
  }

  async getCurrentJtiForSession(sessionId: SessionId): Promise<Jti | null> {
    return (await this.redis.get(this.getSessionJtiKey(sessionId))) as Jti | null;
  }

  async revokeSession(sessionId: SessionId): Promise<void> {
    await this.redis.del(this.getSessionJtiKey(sessionId));
  }

  /**
   * Rotate: if the stored jti still equals `expectedJti`, replace it with `nextJti` and reset the TTL.
   * Atomic compare-and-set, so a refresh token works exactly once even under parallel requests
   * (a non-atomic GET-then-SET would let two refreshes with the same token both succeed).
   */
  rotateIfMatches(sessionId: SessionId, expectedJti: Jti, nextJti: Jti, ttlSeconds: number): Promise<boolean> {
    return this.redis.setIfEquals(this.getSessionJtiKey(sessionId), expectedJti, nextJti, ttlSeconds);
  }

  getSessionJtiKey(sessionId: SessionId): string {
    return `${this.keyPrefix}session:${sessionId}:jti`;
  }
}

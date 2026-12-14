import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { RedisService } from '../../../../platform/redis/redis.service';
import { JtiAllowlistPort } from '../../domain/ports/jti-allowlist.port';

/**
 * Redis-backed refresh-token JTI allowlist (one current JTI per session).
 */
@Injectable()
export class JtiAllowlistAdapter implements JtiAllowlistPort {
  constructor(
    private readonly configService: ConfigService,
    private readonly redis: RedisService
  ) {}

  async setCurrentJtiForSession(sessionId: string, jti: string, ttlSeconds: number): Promise<void> {
    await this.redis.set(this.getSessionJtiKey(sessionId), jti, ttlSeconds);
  }

  getCurrentJtiForSession(sessionId: string): Promise<string | null> {
    return this.redis.get(this.getSessionJtiKey(sessionId));
  }

  async revokeSession(sessionId: string): Promise<void> {
    await this.redis.del(this.getSessionJtiKey(sessionId));
  }

  /**
   * Rotate: if the stored jti matches expected, replace with next and reset TTL.
   * GET-then-SET (not atomic); acceptable for low contention per session.
   */
  async rotateIfMatches(sessionId: string, expectedJti: string, nextJti: string, ttlSeconds: number): Promise<boolean> {
    const key = this.getSessionJtiKey(sessionId);
    const current = await this.redis.get(key);
    if (!current || current !== expectedJti) {
      return false;
    }
    await this.redis.set(key, nextJti, ttlSeconds);
    return true;
  }

  getSessionJtiKey(sessionId: string): string {
    const prefix = this.configService.get<string>('authConfig.token.redis.prefix') || 'auth:';
    return `${prefix}session:${sessionId}:jti`;
  }
}

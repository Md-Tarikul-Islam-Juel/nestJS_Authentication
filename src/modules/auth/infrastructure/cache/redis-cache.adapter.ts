import { Injectable } from '@nestjs/common';
import { RedisService } from '../../../../platform/redis/redis.service';
import { CachePort } from '../../domain/ports/cache.port';

/**
 * Redis Cache Adapter
 * Infrastructure adapter implementing CachePort on top of the platform RedisService.
 */
@Injectable()
export class RedisCacheAdapter implements CachePort {
  constructor(private readonly redis: RedisService) {}

  get(key: string): Promise<string | null> {
    return this.redis.get(key);
  }

  set(key: string, value: string, ttlSeconds: number): Promise<void> {
    return this.redis.set(key, value, ttlSeconds);
  }

  del(key: string): Promise<void> {
    return this.redis.del(key);
  }

  incr(key: string): Promise<number> {
    return this.redis.incr(key);
  }

  expire(key: string, seconds: number): Promise<boolean> {
    return this.redis.expire(key, seconds);
  }

  lrange(key: string, start: number, stop: number): Promise<string[]> {
    return this.redis.lrange(key, start, stop);
  }

  lpush(key: string, ...values: string[]): Promise<number> {
    return this.redis.lpush(key, ...values);
  }

  ltrim(key: string, start: number, stop: number): Promise<void> {
    return this.redis.ltrim(key, start, stop);
  }

  sadd(key: string, ...members: string[]): Promise<number> {
    return this.redis.sadd(key, ...members);
  }

  srem(key: string, ...members: string[]): Promise<number> {
    return this.redis.srem(key, ...members);
  }

  sismember(key: string, member: string): Promise<boolean> {
    return this.redis.sismember(key, member);
  }
}

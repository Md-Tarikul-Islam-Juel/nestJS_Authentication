import { Logger } from '@nestjs/common';
import { ThrottlerStorage } from '@nestjs/throttler';
import { ThrottlerStorageRecord } from '@nestjs/throttler/dist/throttler-storage-record.interface';
import Redis, { RedisOptions } from 'ioredis';

/**
 * Atomic Redis-backed ThrottlerStorage (fixed window + optional block).
 * KEYS[1]=hits key, KEYS[2]=block key. ARGV: ttlMs, limit, blockMs.
 * Returns {totalHits, timeToExpireMs, isBlocked(0/1), timeToBlockExpireMs}.
 */
const INCREMENT_SCRIPT = `
local blockTtl = redis.call('PTTL', KEYS[2])
if blockTtl > 0 then
  local hits = tonumber(redis.call('GET', KEYS[1]) or '0')
  return {hits, math.max(redis.call('PTTL', KEYS[1]), 0), 1, blockTtl}
end
local hits = redis.call('INCR', KEYS[1])
if hits == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]); ttl = tonumber(ARGV[1]) end
if hits > tonumber(ARGV[2]) and tonumber(ARGV[3]) > 0 then
  redis.call('SET', KEYS[2], 1, 'PX', ARGV[3])
  return {hits, ttl, 1, tonumber(ARGV[3])}
end
return {hits, ttl, 0, 0}
`;

export class RedisThrottlerStorage implements ThrottlerStorage {
    private readonly logger = new Logger(RedisThrottlerStorage.name);
    private readonly redis: Redis;

    constructor(options: RedisOptions) {
        this.redis = new Redis(options);
        // Log connection problems instead of emitting an unhandled 'error' event
        this.redis.on('error', err => this.logger.error(`Throttler Redis error: ${err.message}`));
    }

    async increment(
        key: string,
        ttl: number,
        limit: number,
        blockDuration: number,
        throttlerName: string,
    ): Promise<ThrottlerStorageRecord> {
        const hitsKey = `throttler:${throttlerName}:${key}`;
        const [totalHits, timeToExpire, isBlocked, timeToBlockExpire] =
            (await this.redis.eval(INCREMENT_SCRIPT, 2, hitsKey, `${hitsKey}:blocked`, ttl, limit, blockDuration)) as number[];
        return {
            totalHits,
            timeToExpire: Math.ceil(timeToExpire / 1000),
            isBlocked: isBlocked === 1,
            timeToBlockExpire: Math.ceil(timeToBlockExpire / 1000),
        };
    }

    async onApplicationShutdown(): Promise<void> {
        await this.redis.quit();
    }
}

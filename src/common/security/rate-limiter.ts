import {type Request, type Response, type NextFunction} from 'express';
import {randomUUID} from 'crypto';
import {ERROR_CODES} from '@common/errors/error-codes';
import {buildProblem, PROBLEM_CONTENT_TYPE} from '@common/errors/problem';
import {type LoggerService} from '../observability/logger/logger.service';
import {type RedisService} from '@platform/redis/redis.service';

/** 429 as RFC 9457 Problem Details (this middleware runs before Nest's exception filter). */
function sendTooManyRequests(req: Request, res: Response, retryAfterSeconds: number, detail: string): void {
  const header = req.headers['x-request-id'];
  const traceId = (Array.isArray(header) ? header[0] : header) ?? randomUUID();
  const body = buildProblem({title: 'Too Many Requests', status: 429, detail, instance: req.originalUrl, code: ERROR_CODES.RATE_LIMITED, traceId});
  res.setHeader('Retry-After', retryAfterSeconds.toString());
  res.setHeader('X-Request-Id', traceId);
  res.status(429).type(PROBLEM_CONTENT_TYPE).send(JSON.stringify(body));
}

export interface AdaptiveRateLimiterOptions {
  keyPrefix: string;
  windowMs: number;
  maxRequests: number;
  blockDurationMs: number;
  identifierExtractor?: (req: Request) => string[];
  blockResponseMessage?: string;
}

const DEFAULT_RATE_LIMITER_OPTIONS: AdaptiveRateLimiterOptions = {
  keyPrefix: 'rate-limit',
  windowMs: 60_000,
  maxRequests: 50,
  blockDurationMs: 15 * 60_000,
  blockResponseMessage: 'Too many requests, please try again later.'
};

const DEFAULT_WINDOW_SECONDS = Math.ceil(DEFAULT_RATE_LIMITER_OPTIONS.windowMs / 1000);

function defaultIdentifierExtractor(req: Request): string[] {
  const identifiers: string[] = [];
  const forwardedIp = Array.isArray(req.headers['x-forwarded-for']) ? req.headers['x-forwarded-for'][0] : req.headers['x-forwarded-for'];
  const ip = forwardedIp?.split(',')[0]?.trim() || req.ip || req.socket.remoteAddress || 'unknown';
  identifiers.push(`ip:${ip}`);

  if (typeof req.body?.email === 'string') {
    identifiers.push(`email:${req.body.email.toLowerCase()}`);
  }

  const userId = (req.user as {id?: number} | undefined)?.id;
  if (userId) {
    identifiers.push(`user:${userId}`);
  }

  return identifiers;
}

function buildRedisKey(prefix: string, identifiers: string[]): string {
  return `${prefix}:${identifiers.join('|')}`;
}

export function createAdaptiveRateLimiter(
  redisService: RedisService,
  logger: LoggerService,
  options?: Partial<AdaptiveRateLimiterOptions>
): (req: Request, res: Response, next: NextFunction) => Promise<void> {
  const config: AdaptiveRateLimiterOptions = {
    ...DEFAULT_RATE_LIMITER_OPTIONS,
    ...options
  };

  const identifierResolver = config.identifierExtractor ?? defaultIdentifierExtractor;
  const windowSeconds = Math.ceil(config.windowMs / 1000) || DEFAULT_WINDOW_SECONDS;
  const blockSeconds = Math.ceil(config.blockDurationMs / 1000);

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      const identifiers = identifierResolver(req);
      if (identifiers.length === 0) {
        identifiers.push('unknown');
      }

      const key = buildRedisKey(config.keyPrefix, identifiers);
      const blockKey = `${key}:blocked`;

      const existingBlockTtl = await redisService.ttl(blockKey);
      if (existingBlockTtl && existingBlockTtl > 0) {
        const retryAfter = existingBlockTtl;
        sendTooManyRequests(req, res, retryAfter, config.blockResponseMessage ?? 'Rate limit exceeded');
        return;
      }

      const currentCount = await redisService.increment(key, windowSeconds);

      const windowTtl = await redisService.ttl(key);
      const remaining = Math.max(config.maxRequests - currentCount, 0);
      const resetSeconds = windowTtl ?? windowSeconds;

      res.setHeader('RateLimit-Limit', config.maxRequests.toString());
      res.setHeader('RateLimit-Remaining', Math.max(remaining, 0).toString());
      res.setHeader('RateLimit-Reset', Math.max(resetSeconds, 0).toString());
      res.setHeader('X-RateLimit-Limit', config.maxRequests.toString());
      res.setHeader('X-RateLimit-Remaining', Math.max(remaining, 0).toString());
      res.setHeader('X-RateLimit-Reset', Math.max(resetSeconds, 0).toString());

      if (currentCount > config.maxRequests) {
        await redisService.set(blockKey, '1', blockSeconds);
        sendTooManyRequests(req, res, blockSeconds, config.blockResponseMessage ?? 'Rate limit exceeded');
        return;
      }

      next();
    } catch (error) {
      logger.warn('Rate limiter encountered an error, allowing request to proceed', 'createAdaptiveRateLimiter', {
        error: error instanceof Error ? error.message : String(error)
      });
      next();
    }
  };
}

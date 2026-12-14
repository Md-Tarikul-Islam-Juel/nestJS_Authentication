import type {Request} from 'express';

/**
 * Resolve the client IP: first `X-Forwarded-For` entry, else `request.ip`.
 *
 * Note: `X-Forwarded-For` is client-controlled unless a trusted proxy overwrites it.
 */
export function getClientIp(request: Request): string {
  const forwardedFor = request.headers['x-forwarded-for'];
  const first = Array.isArray(forwardedFor) ? forwardedFor[0] : forwardedFor;
  if (first) {
    return first.split(',')[0].trim();
  }
  return request.ip || 'unknown';
}

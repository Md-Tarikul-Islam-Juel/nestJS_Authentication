import {Injectable} from '@nestjs/common';
import {ThrottlerGuard} from '@nestjs/throttler';
import type {Request} from 'express';
import {getClientIp} from '../security/client-ip.util';

/**
 * Throttler Guard for applications behind a proxy
 * Correctly extracts the real IP address from proxy headers
 */
@Injectable()
export class ThrottlerBehindProxyGuard extends ThrottlerGuard {
  protected async getTracker(req: Record<string, unknown>): Promise<string> {
    return getClientIp(req as unknown as Request);
  }
}

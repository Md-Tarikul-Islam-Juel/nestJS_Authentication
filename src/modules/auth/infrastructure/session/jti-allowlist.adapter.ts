import { Injectable } from '@nestjs/common';
import { JtiAllowlistService } from '../../../../platform/redis/jti-allowlist.service';
import { JtiAllowlistPort } from '../../domain/ports/jti-allowlist.port';

@Injectable()
export class JtiAllowlistAdapter implements JtiAllowlistPort {
  constructor(private readonly jtiAllowlistService: JtiAllowlistService) {}

  setCurrentJtiForSession(sessionId: string, jti: string, ttlSeconds: number): Promise<void> {
    return this.jtiAllowlistService.setCurrentJtiForSession(sessionId, jti, ttlSeconds);
  }

  getCurrentJtiForSession(sessionId: string): Promise<string | null> {
    return this.jtiAllowlistService.getCurrentJtiForSession(sessionId);
  }

  revokeSession(sessionId: string): Promise<void> {
    return this.jtiAllowlistService.revokeSession(sessionId);
  }

  rotateIfMatches(sessionId: string, expectedJti: string, nextJti: string, ttlSeconds: number): Promise<boolean> {
    return this.jtiAllowlistService.rotateIfMatches(sessionId, expectedJti, nextJti, ttlSeconds);
  }

  getSessionJtiKey(sessionId: string): string {
    return this.jtiAllowlistService.getSessionJtiKey(sessionId);
  }
}

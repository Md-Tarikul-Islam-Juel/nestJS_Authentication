import type {Jti, SessionId} from '../value-objects/session-ids';
/**
 * JTI Allowlist Port
 * Tracks the single valid refresh-token JTI per session (rotation + revocation).
 */
export interface JtiAllowlistPort {
  setCurrentJtiForSession(sessionId: SessionId, jti: Jti, ttlSeconds: number): Promise<void>;
  getCurrentJtiForSession(sessionId: SessionId): Promise<Jti | null>;
  revokeSession(sessionId: SessionId): Promise<void>;
  rotateIfMatches(sessionId: SessionId, expectedJti: Jti, nextJti: Jti, ttlSeconds: number): Promise<boolean>;
  getSessionJtiKey(sessionId: SessionId): string;
}

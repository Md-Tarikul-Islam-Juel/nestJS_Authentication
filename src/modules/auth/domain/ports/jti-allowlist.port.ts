/**
 * JTI Allowlist Port
 * Tracks the single valid refresh-token JTI per session (rotation + revocation).
 */
export interface JtiAllowlistPort {
  setCurrentJtiForSession(sessionId: string, jti: string, ttlSeconds: number): Promise<void>;
  getCurrentJtiForSession(sessionId: string): Promise<string | null>;
  revokeSession(sessionId: string): Promise<void>;
  rotateIfMatches(sessionId: string, expectedJti: string, nextJti: string, ttlSeconds: number): Promise<boolean>;
  getSessionJtiKey(sessionId: string): string;
}

/**
 * User Session Index Port
 * Maintains the set of active session IDs per user (for "logout everywhere").
 */
export interface UserSessionIndexPort {
  addSession(userId: number, sessionId: string, ttlSeconds: number): Promise<void>;
  listSessions(userId: number): Promise<string[]>;
  getAllSessions(userId: number): Promise<string[]>;
  removeSession(userId: number, sessionId: string): Promise<void>;
  revokeAll(userId: number, allowlistKeyForSid: (sid: string) => string): Promise<number>;
}

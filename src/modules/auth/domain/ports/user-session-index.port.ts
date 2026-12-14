/**
 * User Session Index Port
 * Maintains the set of active session IDs per user (for "logout everywhere").
 */
export interface UserSessionIndexPort {
  addSession(userId: bigint, sessionId: string, ttlSeconds: number): Promise<void>;
  listSessions(userId: bigint): Promise<string[]>;
  getAllSessions(userId: bigint): Promise<string[]>;
  removeSession(userId: bigint, sessionId: string): Promise<void>;
  revokeAll(userId: bigint, allowlistKeyForSid: (sid: string) => string): Promise<number>;
}

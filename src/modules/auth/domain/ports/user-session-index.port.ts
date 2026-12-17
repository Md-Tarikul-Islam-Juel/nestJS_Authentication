import type {SessionId} from '../value-objects/session-ids';
/**
 * User Session Index Port
 * Maintains the set of active session IDs per user (for "logout everywhere").
 */
export interface UserSessionIndexPort {
  addSession(userId: bigint, sessionId: SessionId, ttlSeconds: number): Promise<void>;
  listSessions(userId: bigint): Promise<SessionId[]>;
  getAllSessions(userId: bigint): Promise<SessionId[]>;
  removeSession(userId: bigint, sessionId: SessionId): Promise<void>;
  revokeAll(userId: bigint, allowlistKeyForSid: (sid: SessionId) => string): Promise<number>;
}

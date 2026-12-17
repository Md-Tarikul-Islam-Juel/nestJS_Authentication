import type {User} from '../entities/user.entity';
import type {Tokens} from './jwt-service.port';
import type {Jti, SessionId} from '../value-objects/session-ids';

/**
 * Login sessions backed by access + refresh tokens.
 * Each session has an id (`sid`, indexed per user for logout-all) and a refresh-token id (`jti`)
 * kept in an allowlist, so every refresh token works exactly once.
 */
export interface SessionTokensPort {
  /** Open a new session for the user and issue its access + refresh tokens. */
  startSession(user: User): Promise<Tokens>;

  /** Rotate the refresh token of an existing session. A reused or revoked token throws InvalidTokenError. */
  rotateSession(user: User, sessionId: SessionId, presentedJti: Jti): Promise<Tokens>;
}

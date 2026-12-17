import type {Jti, SessionId} from '../value-objects/session-ids';
/**
 * JTI Generator Port
 * Produces unique token identifiers and session identifiers.
 */
export interface JtiGeneratorPort {
  generateJti(): Jti;
  generateSessionId(): SessionId;
}

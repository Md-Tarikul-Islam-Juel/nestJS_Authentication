/**
 * JTI Generator Port
 * Produces unique token identifiers and session identifiers.
 */
export interface JtiGeneratorPort {
  generateJti(): string;
  generateSessionId(): string;
}

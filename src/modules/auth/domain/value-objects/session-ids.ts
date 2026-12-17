/**
 * Branded string ids: a SessionId can't be passed where a Jti is expected (and vice versa),
 * although both are plain strings at runtime.
 */
export type SessionId = string & {readonly __brand: 'SessionId'};
export type Jti = string & {readonly __brand: 'Jti'};

/** Brand a non-empty session id (e.g. from a verified token payload). */
export function asSessionId(value: string): SessionId {
  if (!value) throw new Error('SessionId must be a non-empty string');
  return value as SessionId;
}

/** Brand a non-empty refresh-token id (e.g. from a verified token payload). */
export function asJti(value: string): Jti {
  if (!value) throw new Error('Jti must be a non-empty string');
  return value as Jti;
}

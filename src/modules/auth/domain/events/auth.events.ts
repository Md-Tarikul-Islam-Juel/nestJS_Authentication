/**
 * Auth domain events. Recorded in the outbox inside the same transaction as the state change,
 * then published by the outbox relay. Payloads hold ids only — never emails, passwords, OTPs or tokens.
 * Shape matches `DomainEvent` in `@common/events` (structural typing, no import needed).
 */
export const AUTH_EVENT_TYPES = {
  USER_REGISTERED: 'auth.user.registered',
  USER_VERIFIED: 'auth.user.verified',
  PASSWORD_CHANGED: 'auth.password.changed',
  PASSWORD_RESET: 'auth.password.reset',
  ALL_SESSIONS_REVOKED: 'auth.sessions.all_revoked',
  ACCOUNT_LOCKED: 'auth.account.locked'
} as const;

export type AuthEventType = (typeof AUTH_EVENT_TYPES)[keyof typeof AUTH_EVENT_TYPES];

export interface AuthEvent {
  readonly type: AuthEventType;
  /** User id as a decimal string. */
  readonly aggregateId: string;
  readonly occurredAt: Date;
  readonly payload: Readonly<Record<string, string | number | boolean | null>>;
}

const event = (type: AuthEventType, userId: bigint, occurredAt: Date, payload: AuthEvent['payload'] = {}): AuthEvent => ({
  type,
  aggregateId: userId.toString(),
  occurredAt,
  payload
});

export const AuthEvents = {
  userRegistered: (userId: bigint, now: Date): AuthEvent => event(AUTH_EVENT_TYPES.USER_REGISTERED, userId, now),
  userVerified: (userId: bigint, now: Date): AuthEvent => event(AUTH_EVENT_TYPES.USER_VERIFIED, userId, now),
  passwordChanged: (userId: bigint, now: Date): AuthEvent => event(AUTH_EVENT_TYPES.PASSWORD_CHANGED, userId, now),
  passwordReset: (userId: bigint, now: Date): AuthEvent => event(AUTH_EVENT_TYPES.PASSWORD_RESET, userId, now),
  allSessionsRevoked: (userId: bigint, revokedSessions: number, now: Date): AuthEvent =>
    event(AUTH_EVENT_TYPES.ALL_SESSIONS_REVOKED, userId, now, {revokedSessions}),
  accountLocked: (userId: bigint, lockedUntil: Date, now: Date): AuthEvent =>
    event(AUTH_EVENT_TYPES.ACCOUNT_LOCKED, userId, now, {lockedUntil: lockedUntil.toISOString()})
};

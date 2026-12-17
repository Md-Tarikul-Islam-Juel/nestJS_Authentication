/**
 * Source of the current time. Inject it instead of calling `new Date()` / `Date.now()`
 * so time-based rules (expiry, lockout, last-seen) depend on one replaceable source.
 */
export interface ClockPort {
  now(): Date;
}

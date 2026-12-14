/**
 * Authenticated user as seen by other modules (access-token payload).
 * Public contract: exported via modules/auth/index.ts.
 */
export interface AuthUser {
  /** Snowflake user id as a decimal string (JWT payloads are JSON, so no bigint). */
  id: string;
  email: string;
  sid?: string;
  jti?: string;
}

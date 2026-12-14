/**
 * Authenticated user as seen by other modules (access-token payload).
 * Public contract: exported via modules/auth/index.ts.
 */
export interface AuthUser {
  id: number;
  email: string;
  sid?: string;
  jti?: string;
}

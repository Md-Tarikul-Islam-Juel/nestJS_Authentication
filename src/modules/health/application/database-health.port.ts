export const DATABASE_HEALTH_PORT = Symbol('DatabaseHealthPort');

/** Readiness probe for the primary database. */
export interface DatabaseHealthPort {
  /** Resolves when the database answers; rejects otherwise. */
  ping(): Promise<void>;
}

/**
 * A fact that happened in a module, stored in the outbox and published after commit.
 * Payload must be JSON-serialisable and must not contain secrets (passwords, OTPs, tokens) or PII.
 */
export interface DomainEvent {
  readonly type: string;
  readonly aggregateId: string;
  readonly occurredAt: Date;
  readonly payload: Readonly<Record<string, unknown>>;
}

/** Handles one event type. Delivery is at-least-once, so handlers must be idempotent. */
export type DomainEventHandler = (event: DomainEvent) => Promise<void>;

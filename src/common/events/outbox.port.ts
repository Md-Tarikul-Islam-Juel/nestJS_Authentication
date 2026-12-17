import type {DomainEvent} from './domain-event';

/**
 * Transactional outbox. Pass the transaction handle from `UnitOfWorkPort.withTransaction`
 * so events are stored atomically with the state change they describe.
 */
export interface OutboxPort {
  /** Store events for later publishing. `tx` = transaction handle; omit to write on its own. */
  add(events: readonly DomainEvent[], tx?: unknown): Promise<void>;
}

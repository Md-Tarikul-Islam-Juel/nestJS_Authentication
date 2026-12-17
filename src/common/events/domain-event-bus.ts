import {Injectable} from '@nestjs/common';
import type {DomainEvent, DomainEventHandler} from './domain-event';

/**
 * In-process dispatcher used by the outbox relay. Modules subscribe their handlers on init.
 * `publish` runs every handler for the event type and rejects if any of them fails,
 * so the relay keeps the event and retries it.
 */
@Injectable()
export class DomainEventBus {
  private readonly handlers = new Map<string, DomainEventHandler[]>();

  subscribe(type: string, handler: DomainEventHandler): void {
    this.handlers.set(type, [...(this.handlers.get(type) ?? []), handler]);
  }

  async publish(event: DomainEvent): Promise<void> {
    for (const handler of this.handlers.get(event.type) ?? []) {
      await handler(event);
    }
  }
}

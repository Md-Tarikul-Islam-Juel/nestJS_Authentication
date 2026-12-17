import {Inject, Injectable, type OnModuleInit} from '@nestjs/common';
import type {DomainEvent} from '@common/events/domain-event';
import {DomainEventBus} from '@common/events/domain-event-bus';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import {AUTH_EVENT_TYPES} from '../../domain/events/auth.events';
import {LOGGER_PORT} from '../di-tokens';

/**
 * Security audit trail: writes one structured `audit` log line per auth event.
 * Runs from the outbox relay (at-least-once), so a line may repeat — consumers dedupe on
 * type + aggregateId + occurredAt. Events carry ids only, never secrets or PII.
 */
@Injectable()
export class AuthAuditHandler implements OnModuleInit {
  constructor(
    private readonly bus: DomainEventBus,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort
  ) {}

  onModuleInit(): void {
    for (const type of Object.values(AUTH_EVENT_TYPES)) {
      this.bus.subscribe(type, event => this.handle(event));
    }
  }

  private async handle(event: DomainEvent): Promise<void> {
    this.logger.info('audit', 'AuthAudit', {
      event: event.type,
      userId: event.aggregateId,
      occurredAt: event.occurredAt.toISOString(),
      ...event.payload
    });
  }
}

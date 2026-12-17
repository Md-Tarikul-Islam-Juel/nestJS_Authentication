import {Global, Module} from '@nestjs/common';
import {DomainEventBus} from '@common/events/domain-event-bus';
import {OUTBOX_PORT} from '@common/events/di-tokens';
import {LoggerModule} from '@common/observability/logger/logger.module';
import {OutboxRelayService} from './outbox-relay.service';
import {PrismaOutboxAdapter} from './prisma-outbox.adapter';

/** Transactional outbox: OUTBOX_PORT for writers, DomainEventBus for subscribers, relay on a schedule. */
@Global()
@Module({
  imports: [LoggerModule],
  providers: [DomainEventBus, OutboxRelayService, {provide: OUTBOX_PORT, useClass: PrismaOutboxAdapter}],
  exports: [DomainEventBus, OUTBOX_PORT]
})
export class OutboxModule {}

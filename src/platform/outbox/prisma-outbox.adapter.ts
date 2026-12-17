import {Injectable} from '@nestjs/common';
import type {Prisma} from '@prisma/client';
import type {DomainEvent} from '@common/events/domain-event';
import type {OutboxPort} from '@common/events/outbox.port';
import {nextSnowflakeId} from '@common/utils/snowflake.util';
import {PrismaService} from '@platform/prisma/prisma.service';

/** OutboxPort over the `outbox_events` table. */
@Injectable()
export class PrismaOutboxAdapter implements OutboxPort {
  constructor(private readonly prisma: PrismaService) {}

  async add(events: readonly DomainEvent[], tx?: unknown): Promise<void> {
    if (events.length === 0) return;
    const db = (tx as Prisma.TransactionClient | undefined) ?? this.prisma;
    await db.outboxEvent.createMany({
      data: events.map(event => ({
        id: nextSnowflakeId(),
        type: event.type,
        aggregateId: event.aggregateId,
        payload: event.payload as Prisma.InputJsonObject,
        occurredAt: event.occurredAt
      }))
    });
  }
}

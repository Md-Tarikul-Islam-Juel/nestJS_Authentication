import {Inject, Injectable} from '@nestjs/common';
import {Cron, CronExpression} from '@nestjs/schedule';
import type {Prisma} from '@prisma/client';
import {DomainEventBus} from '@common/events/domain-event-bus';
import {LOGGER_PORT} from '@common/observability/logger/di-tokens';
import type {LoggerPort} from '@common/observability/logger/logger.port';
import type {ClockPort} from '@common/time/clock.port';
import {CLOCK_PORT} from '@common/time/di-tokens';
import {PrismaService} from '@platform/prisma/prisma.service';

const BATCH_SIZE = 100;
/** After this many failed deliveries an event stays in the table for manual inspection. */
const MAX_ATTEMPTS = 10;
const TX_TIMEOUT_MS = 30_000;

interface OutboxRow {
  id: bigint;
  type: string;
  aggregateId: string;
  payload: Prisma.JsonValue;
  occurredAt: Date;
}

/**
 * Publishes pending outbox events to the in-process DomainEventBus (at-least-once).
 * Rows are claimed with FOR UPDATE SKIP LOCKED, so several instances can run the relay safely.
 */
@Injectable()
export class OutboxRelayService {
  private running = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly bus: DomainEventBus,
    @Inject(CLOCK_PORT) private readonly clock: ClockPort,
    @Inject(LOGGER_PORT) private readonly logger: LoggerPort
  ) {}

  @Cron(CronExpression.EVERY_10_SECONDS)
  async relay(): Promise<void> {
    if (this.running) return; // previous tick still busy on this instance
    this.running = true;
    try {
      await this.prisma.$transaction(tx => this.publishBatch(tx), {timeout: TX_TIMEOUT_MS});
    } catch (error) {
      // Never crash the scheduler; unpublished rows are retried on the next tick
      this.logger.error('Outbox relay failed', 'OutboxRelayService', error instanceof Error ? error.stack : undefined);
    } finally {
      this.running = false;
    }
  }

  private async publishBatch(tx: Prisma.TransactionClient): Promise<void> {
    const rows = await tx.$queryRaw<OutboxRow[]>`
      SELECT "id", "type", "aggregateId", "payload", "occurredAt"
      FROM "outbox_events"
      WHERE "publishedAt" IS NULL AND "attempts" < ${MAX_ATTEMPTS}
      ORDER BY "occurredAt"
      LIMIT ${BATCH_SIZE}
      FOR UPDATE SKIP LOCKED`;

    for (const row of rows) {
      try {
        await this.bus.publish({
          type: row.type,
          aggregateId: row.aggregateId,
          occurredAt: row.occurredAt,
          payload: (row.payload ?? {}) as Record<string, unknown>
        });
        await tx.outboxEvent.update({where: {id: row.id}, data: {publishedAt: this.clock.now()}});
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        await tx.outboxEvent.update({where: {id: row.id}, data: {attempts: {increment: 1}, lastError: message.slice(0, 500)}});
        this.logger.warn('Outbox event delivery failed', 'OutboxRelayService', undefined, {eventId: row.id.toString(), type: row.type, error: message});
      }
    }
  }
}

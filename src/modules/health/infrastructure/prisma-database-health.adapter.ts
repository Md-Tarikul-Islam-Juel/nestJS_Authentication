import {Injectable} from '@nestjs/common';
import {PrismaService} from '../../../platform/prisma/prisma.service';
import type {DatabaseHealthPort} from '../application/database-health.port';

@Injectable()
export class PrismaDatabaseHealthAdapter implements DatabaseHealthPort {
  constructor(private readonly prisma: PrismaService) {}

  async ping(): Promise<void> {
    await this.prisma.$queryRaw`SELECT 1`;
  }
}

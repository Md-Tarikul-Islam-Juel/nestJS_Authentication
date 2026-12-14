import { Module } from '@nestjs/common';
import { PrismaModule } from '../../platform/prisma/prisma.module';
import { DATABASE_HEALTH_PORT } from './application/database-health.port';
import { PrismaDatabaseHealthAdapter } from './infrastructure/prisma-database-health.adapter';
import { HealthController } from './interface/health.controller';

@Module({
    imports: [PrismaModule],
    controllers: [HealthController],
    providers: [{ provide: DATABASE_HEALTH_PORT, useClass: PrismaDatabaseHealthAdapter }],
})
export class HealthModule { }

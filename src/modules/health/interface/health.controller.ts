import {Controller, Get, Inject} from '@nestjs/common';
import {ApiOperation, ApiResponse, ApiTags} from '@nestjs/swagger';
import {DATABASE_HEALTH_PORT, type DatabaseHealthPort} from '../application/database-health.port';

@ApiTags('Health')
@Controller('health')
export class HealthController {
  constructor(@Inject(DATABASE_HEALTH_PORT) private readonly database: DatabaseHealthPort) {}

  @Get()
  @ApiOperation({summary: 'Health check endpoint'})
  @ApiResponse({status: 200, description: 'Service is healthy'})
  async health() {
    return {
      status: 'ok',
      timestamp: new Date().toISOString()
    };
  }

  @Get('ready')
  @ApiOperation({summary: 'Readiness check endpoint'})
  @ApiResponse({status: 200, description: 'Service is ready'})
  async ready() {
    await this.database.ping();
    return {
      status: 'ready',
      timestamp: new Date().toISOString()
    };
  }

  @Get('live')
  @ApiOperation({summary: 'Liveness check endpoint'})
  @ApiResponse({status: 200, description: 'Service is alive'})
  async live() {
    return {
      status: 'alive',
      timestamp: new Date().toISOString()
    };
  }
}

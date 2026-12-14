import {Global, Module} from '@nestjs/common';
import {ConfigModule} from '@nestjs/config';
import {PiiMaskerService} from '../../data-protection/pii-masker.service';
import {LOGGER_PORT} from './di-tokens';
import {LoggerAdapter} from './logger.adapter';
import {LoggerService} from './logger.service';

@Global()
@Module({
  imports: [ConfigModule],
  providers: [LoggerService, PiiMaskerService, {provide: LOGGER_PORT, useClass: LoggerAdapter}],
  exports: [LoggerService, PiiMaskerService, LOGGER_PORT]
})
export class LoggerModule {}

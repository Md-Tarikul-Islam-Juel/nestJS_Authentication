import {Global, Module} from '@nestjs/common';
import {CLOCK_PORT} from './di-tokens';
import {SystemClockAdapter} from './system-clock.adapter';

/** Provides CLOCK_PORT app-wide. */
@Global()
@Module({
  providers: [{provide: CLOCK_PORT, useClass: SystemClockAdapter}],
  exports: [CLOCK_PORT]
})
export class ClockModule {}

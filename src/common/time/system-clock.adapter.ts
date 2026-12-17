import {Injectable} from '@nestjs/common';
import type {ClockPort} from './clock.port';

/** ClockPort backed by the system clock. */
@Injectable()
export class SystemClockAdapter implements ClockPort {
  now(): Date {
    return new Date();
  }
}

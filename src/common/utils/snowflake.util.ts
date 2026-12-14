import {InvalidIdError} from '@common/errors/invalid-id.error';

/**
 * Snowflake IDs: [41-bit ms since EPOCH][10-bit machine id][12-bit sequence] → 64-bit BigInt.
 * Generated in use cases (never by the database); serialized as decimal strings in JSON.
 */
const EPOCH = 1735689600000n; // 2025-01-01T00:00:00.000Z
const MACHINE_BITS = 10n;
const SEQUENCE_BITS = 12n;
const MAX_MACHINE_ID = (1n << MACHINE_BITS) - 1n; // 1023
const MAX_SEQUENCE = (1n << SEQUENCE_BITS) - 1n; // 4095
const MAX_SNOWFLAKE = (1n << 63n) - 1n; // fits a signed BIGINT
const DECIMAL_ID = /^[1-9]\d{0,18}$/;

let lastTimestamp = -1n;
let sequence = 0n;
let machineId: bigint | undefined;

function getMachineId(): bigint {
  if (machineId === undefined) {
    const raw = BigInt(Number.parseInt(process.env.SNOWFLAKE_MACHINE_ID ?? '0', 10) || 0);
    if (raw < 0n || raw > MAX_MACHINE_ID) {
      throw new Error(`SNOWFLAKE_MACHINE_ID must be between 0 and ${MAX_MACHINE_ID}`);
    }
    machineId = raw;
  }
  return machineId;
}

function currentMillis(): bigint {
  return BigInt(Date.now());
}

/** Next unique id. Monotonic per process; waits out clock rollback and sequence overflow. */
export function nextSnowflakeId(): bigint {
  let now = currentMillis();

  if (now < lastTimestamp) {
    // Clock moved backwards (NTP adjustment): wait until it catches up instead of risking duplicates
    while (now < lastTimestamp) now = currentMillis();
  }

  if (now === lastTimestamp) {
    sequence = (sequence + 1n) & MAX_SEQUENCE;
    if (sequence === 0n) {
      while (now <= lastTimestamp) now = currentMillis(); // 4096 ids used this ms → next ms
    }
  } else {
    sequence = 0n;
  }

  lastTimestamp = now;
  return ((now - EPOCH) << (MACHINE_BITS + SEQUENCE_BITS)) | (getMachineId() << SEQUENCE_BITS) | sequence;
}

export function nextSnowflakeIdString(): string {
  return nextSnowflakeId().toString();
}

export function nextSnowflakeIds(count: number): bigint[] {
  return Array.from({length: count}, () => nextSnowflakeId());
}

/** True for a bigint or a decimal string within the positive signed 64-bit range. */
export function isValidSnowflakeId(value: unknown): boolean {
  if (typeof value === 'bigint') return value > 0n && value <= MAX_SNOWFLAKE;
  if (typeof value !== 'string' || !DECIMAL_ID.test(value)) return false;
  return BigInt(value) <= MAX_SNOWFLAKE;
}

/** Decimal string → bigint. Throws InvalidIdError (400) when malformed. */
export function parseSnowflakeId(value: string): bigint {
  if (!isValidSnowflakeId(value)) throw new InvalidIdError();
  return BigInt(value);
}

/** Embedded creation time — for debugging/analytics only, never for business logic. */
export function extractSnowflakeTimestamp(id: bigint): Date {
  return new Date(Number((id >> (MACHINE_BITS + SEQUENCE_BITS)) + EPOCH));
}

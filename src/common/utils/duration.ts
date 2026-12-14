const UNIT_SECONDS: Record<string, number> = {s: 1, m: 60, h: 3600, d: 86400};

/**
 * Convert a duration like `"30"`, `"15m"`, `"7d"` to seconds.
 * Unknown formats fall back to `parseInt` (0 if not a number).
 */
export function durationToSeconds(duration: string): number {
  const trimmed = String(duration).trim();
  const match = /^(\d+)\s*([smhd])?$/i.exec(trimmed);
  if (!match) {
    const n = parseInt(trimmed, 10);
    return Number.isFinite(n) ? n : 0;
  }
  return parseInt(match[1], 10) * UNIT_SECONDS[(match[2] || 's').toLowerCase()];
}

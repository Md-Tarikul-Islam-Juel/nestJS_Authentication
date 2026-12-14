/** Default timeout for best-effort I/O (cache, activity writes). */
export const DEFAULT_IO_TIMEOUT_MS = 5000;

/**
 * Reject with `Error(message)` if `promise` does not settle within `ms`.
 * The timer is always cleared, so no stray timers are left behind.
 */
export async function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}

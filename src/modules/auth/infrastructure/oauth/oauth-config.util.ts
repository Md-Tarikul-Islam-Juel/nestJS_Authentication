/** Same contract as `configService.getOrThrow`: a missing OAuth setting fails at startup. */
export function requireOAuthSetting(value: string | undefined, envName: string): string {
  if (!value) {
    throw new TypeError(`Configuration key "${envName}" does not exist`);
  }
  return value;
}

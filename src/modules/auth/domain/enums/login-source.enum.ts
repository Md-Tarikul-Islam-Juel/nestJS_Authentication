export enum LoginSource {
  DEFAULT = 'default',
  GOOGLE = 'google',
  FACEBOOK = 'facebook'
}

/** Parse a stored login source; unknown values fall back to DEFAULT. */
export function toLoginSource(value: string): LoginSource {
  return (Object.values(LoginSource) as string[]).includes(value) ? (value as LoginSource) : LoginSource.DEFAULT;
}

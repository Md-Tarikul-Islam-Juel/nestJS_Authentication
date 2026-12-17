import {type ConfigType, registerAs} from '@nestjs/config';

/** `true`/`false` (any case) → boolean; anything else (incl. unset) → `fallback`. */
const bool = (value: string | undefined, fallback: boolean): boolean => {
  const normalized = value?.trim().toLowerCase();
  if (normalized === 'true') return true;
  if (normalized === 'false') return false;
  return fallback;
};

const int = (value: string | undefined, fallback: number): number => {
  const parsed = parseInt(value ?? '', 10);
  return Number.isNaN(parsed) ? fallback : parsed;
};

/**
 * Auth configuration. Inject it typed — never by string key:
 *   constructor(@Inject(authConfig.KEY) private readonly config: AuthConfig) {}
 */
const authConfig = registerAs('authConfig', () => ({
  bcryptSaltRounds: int(process.env.BCRYPT_SALT_ROUNDS, 14),

  token: {
    useJwe: process.env.USE_JWE?.toLowerCase() === 'true' || process.env.USE_JWE === undefined, // default to true
    jweAccessTokenSecretKey: process.env.JWE_ACCESS_TOKEN_SECRET ?? '1234567890abcdef1234567890abcdef',
    jwtAccessTokenSecretKey: process.env.JWT_ACCESS_TOKEN_SECRET ?? 'abcdefghijklmnopqrstuvwxyza123456',
    jweJwtAccessTokenExpireTime: process.env.JWE_JWT_ACCESS_TOKEN_EXPIRATION ?? '86400s', // default to 1 day
    jweRefreshTokenSecretKey: process.env.JWE_REFRESH_TOKEN_SECRET ?? 'abcdef1234567890abcdef1234567890',
    jwtRefreshTokenSecretKey: process.env.JWT_REFRESH_TOKEN_SECRET ?? 'abcdefghijklmnopqrstuvwxz1234567',
    jweJwtRefreshTokenExpireTime: process.env.JWE_JWT_REFRESH_TOKEN_EXPIRATION ?? '30d', // default to 30 days
    jti: {
      strategy: process.env.REFRESH_JTI_STRATEGY ?? 'uuid', // uuid | nanoid | random-bytes
      length: int(process.env.REFRESH_JTI_LENGTH, 21),
      prefix: process.env.REFRESH_JTI_PREFIX ?? ''
    },
    session: {
      prefix: process.env.SESSION_ID_PREFIX ?? 'sid_'
    },
    redis: {
      prefix: process.env.AUTH_REDIS_PREFIX ?? 'auth:'
    },
    reusePolicy: process.env.REFRESH_REUSE_POLICY ?? 'revoke_session', // revoke_session | revoke_all | lock_user
    enforceNoStore: (process.env.AUTH_NO_STORE ?? 'true').toLowerCase() === 'true'
  },

  lastActivity: {
    // Master switch for last-activity tracking (interceptor → Redis, cron flush → DB, sign-in DB write)
    enabled: (process.env.TRACK_LAST_ACTIVITY_ENABLED ?? 'true').toLowerCase() === 'true'
  },

  otp: {
    otpExpireTime: int(process.env.OTP_EXPIRE_TIME, 5),
    otpMaxFailedAttempts: int(process.env.OTP_MAX_FAILED_ATTEMPTS, 5),
    otpLockoutTime: int(process.env.OTP_LOCKOUT_TIME, 5)
  },

  password: {
    minLength: int(process.env.PASSWORD_MIN_LENGTH, 8),
    maxLength: int(process.env.PASSWORD_MAX_LENGTH, 32),
    requireLowercase: bool(process.env.PASSWORD_REQUIRE_LOWERCASE, true),
    requireUppercase: bool(process.env.PASSWORD_REQUIRE_UPPERCASE, true),
    requireNumbers: bool(process.env.PASSWORD_REQUIRE_NUMBERS, true),
    requireSpecialCharacters: bool(process.env.PASSWORD_REQUIRE_SPECIAL_CHARACTERS, true),
    disallowRepeating: bool(process.env.PASSWORD_DISALLOW_REPEATING, true),
    disallowSequential: bool(process.env.PASSWORD_DISALLOW_SEQUENTIAL, true),
    blacklistCommon: bool(process.env.PASSWORD_BLACKLIST_COMMON, true),
    excludeUsername: bool(process.env.PASSWORD_EXCLUDE_USERNAME, true)
  },

  email: {
    host: process.env.OTP_SENDER_MAIL_HOST,
    port: int(process.env.OTP_SENDER_MAIL_PORT, 587),
    email: process.env.OTP_SENDER_MAIL,
    pass: process.env.OTP_SENDER_MAIL_PASSWORD
  },

  oauth: {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
      callbackUrl: process.env.GOOGLE_CALLBACK_URL
    },
    facebook: {
      clientId: process.env.FACEBOOK_CLIENT_ID,
      clientSecret: process.env.FACEBOOK_CLIENT_SECRET,
      callbackUrl: process.env.FACEBOOK_CALLBACK_URL
    }
  },

  redis: {
    host: process.env.REDIS_HOST,
    port: int(process.env.REDIS_PORT, 6379),
    cacheExpiration: int(process.env.REDIS_CACHE_EXPIRATION, 3600)
  },

  database: {
    host: process.env.DATABASE_HOST,
    port: int(process.env.DATABASE_PORT, 5432),
    user: process.env.DATABASE_USER,
    password: process.env.DATABASE_PASSWORD,
    name: process.env.DATABASE_NAME,
    url: process.env.DATABASE_URL
  }
}));

export type AuthConfig = ConfigType<typeof authConfig>;
export default authConfig;

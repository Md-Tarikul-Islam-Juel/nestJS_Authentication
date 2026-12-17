// Dependency Injection Tokens for Auth Module
export const USER_REPOSITORY_PORT = Symbol('UserRepositoryPort');
export const EMAIL_SERVICE_PORT = Symbol('EmailServicePort');
export const OTP_CACHE_PORT = Symbol('OtpCachePort');
export const USER_ACTIVITY_PORT = Symbol('UserActivityPort');
export const SESSION_TOKENS_PORT = Symbol('SessionTokensPort');
export const OTP_PORT = Symbol('OtpPort');
export const JWT_SERVICE_PORT = Symbol('JwtServicePort');
export {LOGGER_PORT} from '@common/observability/logger/di-tokens';
export const PASSWORD_HASHER_PORT = Symbol('PasswordHasherPort');
export const OTP_GENERATOR_PORT = Symbol('OtpGeneratorPort');
export const JTI_ALLOWLIST_PORT = Symbol('JtiAllowlistPort');
export const JTI_GENERATOR_PORT = Symbol('JtiGeneratorPort');
export const USER_SESSION_INDEX_PORT = Symbol('UserSessionIndexPort');
export const DEV_OTP_VIEWER_PORT = Symbol('DevOtpViewerPort');
/** OtpLockoutPolicy instance built from config (domain rule object, not a port). */
export const OTP_LOCKOUT_POLICY = Symbol('OtpLockoutPolicy');

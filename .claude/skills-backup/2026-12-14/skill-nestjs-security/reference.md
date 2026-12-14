# Security — Reference

Loaded on demand from `SKILL.md`.

## Bootstrap (`main.ts`, `common/security/`)
- Helmet once: frameguard deny, HSTS 1y + subdomains + preload, noSniff, `referrerPolicy: strict-origin-when-cross-origin`, strict CSP (Swagger off or protected in prod). `disable('x-powered-by')`, body limit `1mb`.
- CORS: origin callback vs `ALLOWED_ORIGINS` (`getOrThrow`); never `*`; explicit methods; headers `Content-Type, Authorization, X-Organization-Id, Idempotency-Key, X-CSRF-Token, X-Request-Id`; expose `X-Request-Id`; `credentials: true`; `maxAge 3600`.
- `trust proxy` only behind a known proxy. Global `ValidationPipe({whitelist, forbidNonWhitelisted, transform})`; every string `@MaxLength`.

## Rate limits
Redis throttler storage (shared across instances) + global `ThrottlerBehindProxyGuard`. Tiers: global 60/min · auth (signin/signup/forgot) 5/min · OTP 3/min per IP **and** per email · heavy 10/min. 429 + `Retry-After`. Add DDoS/IP-control/geo guards where required. `@SkipThrottle()` only for health/internal.

## Cookies
Refresh cookie: `httpOnly`, `secure` (prod), `sameSite: 'strict'`, `path: '/auth'`, `maxAge` = refresh TTL, domain from env; clear with the same path. Access token in memory only; never localStorage.

## Inputs & outbound
- SQL: Prisma API or tagged `$queryRaw`; `$queryRawUnsafe`/`$executeRawUnsafe` banned (ESLint `no-restricted-syntax`).
- User URLs: `@IsSecureUrl()` / `SSRFProtectionService` — block private/loopback/link-local/metadata IPs, re-check after DNS + redirects, scheme/host allowlist.
- Uploads: size limit, magic-byte type check, re-encode images, server-generated keys, correct `Content-Type`/`Content-Disposition`.

## Secrets, logs, audit
- Secrets only in env/secret manager, validated at boot (`config/env/env.schema.ts`); key rotation with `kid`; `.env` never committed.
- Redact `password*, token*, authorization, cookie, otp, secret, apiKey, cardNumber` (`pii-masker.service.ts`); never log token responses or env values.
- Audit: signin ok/fail, lockout, password change/reset, token reuse, role/permission changes, `PERMISSION_DENIED` (user, org, IP, UA, requestId, time).

## OWASP API Top 10
1 object auth → tenant/owner filters · 2 auth → short TTL, rotation, lockout · 3 property auth → whitelist DTOs + response mappers · 4 resources → throttle, page caps, body limits · 5 function auth → permission guard everywhere · 6 business flows → per-flow limits · 7 SSRF → URL guard · 8 misconfig → Helmet/CORS/no prod debug · 9 inventory → versioning/deprecation · 10 third-party → validate, timeout, size-limit responses.

## Supply chain
`npm audit --omit=dev` in CI; never `audit fix --force`; lockfile committed; review install scripts of new deps.

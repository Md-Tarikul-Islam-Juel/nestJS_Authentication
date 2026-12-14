---
name: nestjs-security
description: Security for this NestJS backend - Helmet, CORS, rate limiting (Redis throttler tiers), validation/sanitization, authentication (JWT/JWE, refresh rotation, JTI allowlist, OTP, lockout, OAuth), authorization, CSRF, SSRF, injection, secrets, PII masking, cookies, uploads, audit logging, OWASP API Top 10. Use for any auth, guard, header, secret or hardening task.
---

# Security

## Bootstrap (`main.ts`, `common/security/*`)
- **Helmet** once: `frameguard deny`, HSTS `maxAge 31536000, includeSubDomains, preload`, `noSniff`, `referrerPolicy strict-origin-when-cross-origin`, CSP strict in prod (relax only for Swagger route; disable Swagger in prod or protect it).
- **CORS**: origin callback against `ALLOWED_ORIGINS` (env, comma list, `getOrThrow`); never `*` (and never `*` + `credentials`); explicit `methods`, `allowedHeaders` (`Content-Type, Authorization, X-Organization-Id, Idempotency-Key, X-CSRF-Token, X-Request-Id`), `exposedHeaders: ['X-Request-Id']`, `credentials: true`, `maxAge 3600`.
- `app.set('trust proxy', …)` only behind a known proxy (needed for correct IPs in throttling/geo). Body size limits (`json({limit: '1mb'})`), `disable('x-powered-by')`.
- Global `ValidationPipe({whitelist: true, forbidNonWhitelisted: true, transform: true})`; every string has `@MaxLength`; enums `@IsEnum`; nested `@ValidateNested() @Type()`.

## Rate limiting
- `ThrottlerModule` with Redis storage (`common/security/redis-throttler.storage.ts`, atomic Lua) so limits hold across instances; global `APP_GUARD` (`ThrottlerBehindProxyGuard` uses real client IP).
- Tiers: `global` 60/min · `auth` 5/min (signin, signup, forgot-password) · `otp` 3/min per IP **and** per email · `heavy` 10/min (exports, search). `@Throttle({auth: {ttl: 60_000, limit: 5}})`, `@SkipThrottle()` only for health/internal.
- 429 as RFC 7807 with `Retry-After`. Add `DDoSProtectionGuard`, `IPControlGuard` (allow/block lists in Redis), `GeolocationGuard` (country allowlist) where required.

## Authentication
- Passwords: bcrypt cost ≥ 12 (or argon2id), policy validator (length ≥ 8–12, breached/common check), never logged, max 72 bytes for bcrypt.
- Access token: short TTL (5–15 min), `HS256`/`RS256` with secrets ≥ 32 bytes from env via `getOrThrow` — **no fallback secrets in code**; optional JWE wrapping (`USE_JWE`). Payload minimal (`sub/id, sid, jti`), no PII.
- Refresh token: long TTL, **rotated on every use**; per-session `jti` stored in the JTI allowlist (Redis) and swapped atomically (`rotateIfMatches`); reuse of an old jti ⇒ revoke the session (token theft). Logout-all revokes every session via the user-session index.
- OTP: CSPRNG 6 digits, stored hashed or in Redis with TTL (≤ 5 min), single use, max attempts then lock (`failedOtpAttempts`, `accountLockedUntil`); resend throttled.
- Generic auth errors ("invalid credentials") — never reveal whether an email exists; constant-time comparisons.
- OAuth (Google/Facebook): validate `state`, verify email from provider, link by verified email only.

## Authorization & CSRF
- Every route: `AccessTokenStrategy` guard + permission check (`nestjs-permission-role`); object-level checks in the use case (filter by user/org) — guards are not enough (OWASP API1/API3/API5).
- Cookie-based auth ⇒ `CsrfGuard` (token from `GET /security/csrf-token`, sent in `X-CSRF-Token`) on state-changing routes. Header-bearer auth doesn't need CSRF.

## Cookies & token storage
Refresh token in cookie: `httpOnly, secure (prod), sameSite 'strict', path '/auth', maxAge = refresh TTL, domain from env`; `clearCookie` with the identical path. Access token in memory only. Never localStorage/sessionStorage. `Cache-Control: no-store` on token responses.

## Injection, SSRF, uploads
- Prisma API is parameterized; raw SQL only via `$queryRaw\`...${v}\``/`Prisma.sql`; `$queryRawUnsafe`/`$executeRawUnsafe` banned (ESLint `no-restricted-syntax`).
- Any user-supplied URL → `@IsSecureUrl()` / `SSRFProtectionService` (block private/loopback/link-local/metadata IPs, re-check after DNS resolution and redirects, allowlist schemes/hosts).
- Uploads: size limit, magic-byte MIME check (not extension), re-encode images, random storage keys, never serve from the app origin without `Content-Disposition`/correct type.

## Secrets & config
All secrets in env/secret manager, validated at boot (`config/env/env.schema.ts`, fail fast). Rotate JWT/JWE keys with a key id (`kid`). Never commit `.env`; `.env.example` has placeholders only.

## Logging, PII, audit
- Redact `password*, token*, authorization, cookie, otp, secret, apiKey, cardNumber` in request logs (`common/data-protection/pii-masker.service.ts`); never log response bodies with tokens or env values.
- Audit log security events: signin success/failure, lockout, password change/reset, token reuse, role/permission changes, `PERMISSION_DENIED` (user, org, IP, UA, request id, timestamp).

## OWASP API Top 10 quick map
API1 object auth → tenant/user filters · API2 auth → short TTL + rotation + lockout · API3 property auth → whitelist DTOs + response mappers · API4 resource use → throttling, pagination caps, body limits · API5 function auth → permission guard on every route · API6 business flows → per-flow limits (OTP, signup) · API7 SSRF → URL guard · API8 misconfig → Helmet/CORS/no debug in prod · API9 inventory → versioning + deprecation · API10 third-party → validate/timeout/limit external responses.

## Dependency hygiene
`npm audit --omit=dev` in CI; no `audit fix --force`; pin via lockfile; review install scripts of new packages.

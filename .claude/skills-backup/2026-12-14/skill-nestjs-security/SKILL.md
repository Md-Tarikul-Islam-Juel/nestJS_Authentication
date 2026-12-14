---
name: nestjs-security
description: Hardening and auth security - Helmet, CORS, rate limits, validation, passwords, JWT/JWE, refresh rotation, OTP, CSRF, SSRF, injection, secrets, cookies, uploads, audit logs, OWASP API Top 10. Use for auth, guards, headers, secrets or any security review.
---

# Security

> Full configs (Helmet/CORS values, throttle tiers, cookie flags, SSRF/upload rules, redaction list, audit events, OWASP map): [reference.md](reference.md) — read it when configuring or reviewing those areas.

## Always
- Global `ValidationPipe({whitelist, forbidNonWhitelisted, transform})`; every string `@MaxLength`.
- Every route: auth guard + permission check **and** tenant/owner filter in the use case.
- Secrets only from env via `getOrThrow`, validated at boot — no fallback secrets in code.
- Throttle auth/OTP/heavy routes (Redis storage, proxy-aware IP); 429 + `Retry-After`.
- Parameterized SQL only; user URLs through `SSRFProtectionService`; uploads checked by magic bytes.
- Never log passwords, tokens, cookies, OTPs, secrets; audit security events.

## Authentication
- Passwords: bcrypt cost ≥ 12 (≤ 72 bytes) or argon2id; policy + breached check; never logged.
- Access token 5–15 min; secrets ≥ 32 bytes via `getOrThrow` — **no fallback secrets**; optional JWE; payload `id, sid, jti` only.
- Refresh token rotated every use: per-session jti in Redis allowlist, atomic `rotateIfMatches`; old jti reused ⇒ revoke session. Logout-all via session index. `Cache-Control: no-store` on token responses.
- OTP: CSPRNG 6 digits, TTL ≤ 5 min, single use, attempt limit → lock (`failedOtpAttempts`, `accountLockedUntil`), resend throttled.
- Generic auth errors (never reveal account existence); constant-time compares.
- OAuth: verify `state`, use provider-verified email only.

## Authorization & CSRF
Guard + permission on every route (→ nestjs-permission-role) **and** tenant/owner filter in the use case. Cookie auth ⇒ `CsrfGuard` on state changes (token from `GET /security/csrf-token`, header `X-CSRF-Token`).

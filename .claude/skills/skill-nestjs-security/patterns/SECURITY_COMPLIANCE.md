---
name: security_compliance
description: Concrete implementation guide for security, auth, authorization, OWASP, and compliance in the NestJS backend.
---

# Security & Compliance — Implementation Guide

> **AI Rule:** For every security task, locate the relevant section below, follow the exact implementation pattern, and never skip a step. All rules here are mandatory unless the user explicitly overrides them.

---

## 1. HTTP Hardening (Helmet)

**Install:**
```bash
npm install helmet
```

Apply Helmet **once** in `main.ts` using an explicit configuration object. Pass all options directly into `helmet()` — do **not** call individual middleware like `helmet.hsts()` separately, as that double-applies the header.

```typescript
// main.ts
import helmet from 'helmet';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);

  app.use(
    helmet({
      // Prevent clickjacking — deny all framing
      xFrameOptions: { action: 'deny' },

      // Force HTTPS for 1 year; apply to all subdomains.
      // Add `preload: true` only after confirming EVERY subdomain serves HTTPS (preload is hard to undo).
      strictTransportSecurity: {
        maxAge: 31_536_000,       // 1 year in seconds
        includeSubDomains: true,
      },

      // Prevent MIME-type sniffing (X-Content-Type-Options: nosniff)
      xContentTypeOptions: true,

      // Helmet sets X-XSS-Protection: 0 — the legacy browser filter is itself exploitable (OWASP)
      xXssProtection: true,

      // Control referrer information sent with requests
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },

      // JSON API: lock everything down. Swagger UI gets its own relaxed CSP (see below).
      contentSecurityPolicy: {
        directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"] },
      },
    }),
  );

  await app.listen(3000);
}
```

> **Swagger UI:** a strict `default-src 'none'` CSP blocks Swagger's scripts and styles. Mount a second Helmet instance with a relaxed CSP **only** on the docs path (e.g. `app.use('/docs', helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'", "'unsafe-inline'"], styleSrc: ["'self'", "'unsafe-inline'"], imgSrc: ["'self'", 'data:'] } } }))`) and disable Swagger in production if it is not needed.

**Headers applied and their purpose:**

| Header | Value | Protects Against |
|---|---|---|
| `X-Frame-Options` | `DENY` | Clickjacking |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Protocol downgrade, cookie hijacking |
| `X-Content-Type-Options` | `nosniff` | MIME-type sniffing attacks |
| `X-XSS-Protection` | `0` | Disables the buggy legacy XSS auditor (OWASP recommendation) |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'` | Content injection when a JSON response is opened as a page |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Referrer leakage |

---

## 2. CORS Configuration

CORS (Cross-Origin Resource Sharing) controls which external domains can call your API. Misconfigured CORS is a direct path to credential theft and CSRF attacks. **Never use `origin: '*'` in any environment that handles authenticated requests.**

---

### 2.1 Environment Setup

Define allowed origins as a comma-separated list in your `.env` files:

```bash
# .env.development
ALLOWED_ORIGINS=http://localhost:3000,http://localhost:4200

# .env.production
ALLOWED_ORIGINS=https://app.example.com,https://admin.example.com
```

Load and validate in `ConfigModule` (fail fast if missing in production):

```typescript
// config/cors.config.ts
import { registerAs } from '@nestjs/config';

export default registerAs('cors', () => ({
  allowedOrigins: process.env.ALLOWED_ORIGINS?.split(',').map((o) => o.trim()) ?? [],
}));
```

---

### 2.2 Full CORS Setup in `main.ts`

```typescript
// main.ts
import { ConfigService } from '@nestjs/config';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  const cfg = app.get(ConfigService);

  const allowedOrigins = cfg.getOrThrow<string>('ALLOWED_ORIGINS')
    .split(',')
    .map((o) => o.trim());

  app.enableCors({
    // ✅ Validate each request origin against the allowlist
    origin: (requestOrigin, callback) => {
      // Allow server-to-server requests (no Origin header)
      if (!requestOrigin) return callback(null, true);

      // Unknown origin → no CORS headers (browser blocks it). Never pass an Error here:
      // that turns every blocked preflight into a 500.
      callback(null, allowedOrigins.includes(requestOrigin));
    },

    // Allowed HTTP methods — omit OPTIONS; NestJS handles preflight automatically
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],

    // Headers the client is allowed to send
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-Requested-With',
      'Accept',
      'Idempotency-Key',   // Required for safe retries on POST (payments, orders)
    ],

    // Headers the browser is allowed to read from the response
    exposedHeaders: ['X-Request-Id', 'Retry-After', 'Location', 'Deprecation', 'Sunset'],

    // Allow cookies in cross-origin requests.
    // ⚠️ Needed only for HttpOnly refresh-token cookies; the Authorization header works without it.
    credentials: true,

    // Cache preflight response for 1 hour (reduces OPTIONS request overhead)
    maxAge: 3600,
  });

  await app.listen(3000);
}
```

---

### 2.3 Option Reference

| Option | Value Used | Why |
|---|---|---|
| `origin` | Dynamic validator function | Validates each request against the allowlist; unknown origins get no CORS headers |
| `methods` | `GET POST PUT PATCH DELETE` | Explicitly whitelist only needed verbs |
| `allowedHeaders` | See above | Permit only headers the API actually consumes |
| `exposedHeaders` | `X-Request-Id, Retry-After, Location, Deprecation, Sunset` | Allow frontend to read trace IDs, retry hints and deprecation notices (total count is in the body) |
| `credentials` | `true` | Required for HttpOnly cookies to pass cross-origin (not needed for the `Authorization` header) |
| `maxAge` | `3600` | Browser caches preflight for 1 hour, reducing latency |

---

### 2.4 Common Mistakes to Avoid

| ❌ Wrong | ✅ Correct |
|---|---|
| `origin: '*'` | Dynamic origin validator against allowlist |
| `origin: '*'` with `credentials: true` | **Invalid — browsers block this combination entirely** |
| Hardcoding origins in code | Read from `ALLOWED_ORIGINS` env var |
| No `maxAge` | Set `maxAge: 3600` to cache preflight responses |
| Allowing all headers | Whitelist only headers your API uses |

> **Note:** Setting `credentials: true` with `origin: '*'` is not just insecure — browsers will **refuse** the response entirely. Always pair `credentials: true` with a specific origin allowlist.

---

## 3. Rate Limiting & Throttling

Rate limiting prevents brute-force attacks, credential stuffing, DoS, and API abuse. Apply it globally with sensible defaults, then tighten limits on sensitive endpoints (auth, payments, OTP).

---

### 3.1 Install

```bash
npm install @nestjs/throttler
```

---

### 3.2 Module Setup — One Global Throttler + Redis Storage

Register **one** throttler named `default` as the global limit. Every throttler registered in `forRoot` applies to **every** route, so do **not** register extra named tiers (an `auth` tier of 5/min there would throttle the whole API to 5/min). Stricter limits are per-route overrides of `default`.

```typescript
// common/security/security.module.ts
ThrottlerModule.forRootAsync({
  inject: [ConfigService],
  useFactory: (cfg: ConfigService) => ({
    throttlers: [{ name: 'default', ttl: 60_000, limit: 60 }],      // 60 req/min per client
    storage: new ThrottlerStorageRedisService(cfg.getOrThrow('REDIS_URL')), // shared across instances
  }),
}),

// app.module.ts
providers: [{ provide: APP_GUARD, useClass: ThrottlerBehindProxyGuard }],
```

`ThrottlerBehindProxyGuard` tracks the real client IP. Behind a proxy, set `app.set('trust proxy', 1)` (number of trusted hops) and read `req.ip` — never trust a raw `X-Forwarded-For` header, any client can forge it.

---

### 3.3 Per-Endpoint Overrides

Override the `default` throttler on sensitive routes:

```typescript
// auth.controller.ts
import { Throttle, SkipThrottle } from '@nestjs/throttler';

const AUTH_LIMIT = { default: { ttl: 60_000, limit: 5 } };   // brute-force protection
const OTP_SEND_LIMIT = { default: { ttl: 60_000, limit: 3 } };

@Controller({ path: 'auth', version: '1' })
export class AuthController {
  @Throttle(AUTH_LIMIT)
  @Post('sessions')                 // sign-in
  signIn(@Body() dto: SignInDto) { ... }

  @Throttle(AUTH_LIMIT)
  @Post('verify-otp')
  verifyOtp(@Body() dto: VerifyOtpDto) { ... }

  @Throttle(OTP_SEND_LIMIT)
  @Post('resend-otp')
  resendOtp(@Body() dto: ResendOtpDto) { ... }
}

// Expensive endpoints
@Throttle({ default: { ttl: 60_000, limit: 10 } })
@Get('reports/export')
exportReport() { ... }

// Internal probes only
@SkipThrottle()
@Controller('health')
export class HealthController { ... }
```

Throttling by IP alone is weak against distributed credential stuffing — also count failed attempts **per account** (`failedOtpAttempts` / lockout) in the use case.

---

### 3.4 429 Response with `Retry-After`

`ThrottlerGuard` throws `ThrottlerException`; the global exception filter turns it into an RFC 9457 `429` (`code: RATE_LIMITED`). Send `Retry-After` with the **remaining** wait, not the window length:

```typescript
// common/guards/throttler-proxy.guard.ts
@Injectable()
export class ThrottlerBehindProxyGuard extends ThrottlerGuard {
  protected async getTracker(req: Request): Promise<string> {
    return req.ip ?? 'unknown';                       // correct with `trust proxy`
  }

  protected async throwThrottlingException(context: ExecutionContext, detail: ThrottlerLimitDetail): Promise<void> {
    const res = context.switchToHttp().getResponse<Response>();
    const waitSeconds = detail.isBlocked ? detail.timeToBlockExpire : detail.timeToExpire;
    res.header('Retry-After', String(Math.max(1, Math.ceil(waitSeconds))));
    throw new ThrottlerException();
  }
}
```

---

### 3.5 Throttle Tier Strategy

| Tier | TTL | Limit | Apply To |
|---|---|---|---|
| `default` (global) | 60s | 60 req | All routes |
| Auth override | 60s | 5 req | sign-in, register, verify-otp, reset-password |
| OTP-send override | 60s | 3 req | resend-otp, forget-password |
| Heavy override | 60s | 10 req | Report exports, bulk search, CSV downloads |

> **Rule:** Always tighten limits on any endpoint that touches credentials, OTPs, or triggers external calls (email/SMS). A single unauthenticated endpoint with no rate limit is an open door to DoS and SMS/email bombing.

---

## 4. Input Validation & Sanitization

Apply `ValidationPipe` globally with `whitelist: true` and `forbidNonWhitelisted: true`. This strips unknown fields and prevents injection.

```typescript
// main.ts
app.useGlobalPipes(
  new ValidationPipe({
    whitelist: true,
    forbidNonWhitelisted: true,
    transform: true,
    // No enableImplicitConversion: it turns the string "false" into boolean true.
    // Convert explicitly with @Type(() => Number) / @Transform on the fields that need it.
  }),
);
```

All DTOs must use `class-validator` decorators:

```typescript
import { IsEmail, IsString, MinLength, MaxLength } from 'class-validator';

export class SignInDto {
  @IsEmail()
  @MaxLength(254)
  email!: string;

  // Sign-in only caps the length; the password POLICY (min length, classes) applies
  // when a password is SET (register/reset/change), otherwise old passwords stop working.
  @IsString()
  @IsNotEmpty()
  @MaxLength(72)            // bcrypt only uses the first 72 BYTES; reject longer input
  password!: string;
}
```


## 5. OWASP API Security Top 10 — Checklist

| # | Risk | Mitigation in this project |
|---|---|---|
| API1 | Broken Object Level Authorization | Always filter by `userId`/`orgId` in queries |
| API2 | Broken Authentication | Short TTL access JWTs, rotating refresh tokens (allowlisted `jti`), lockout + throttling |
| API3 | Broken Object Property Level Auth | Whitelist-only DTOs, mapper pattern |
| API4 | Unrestricted Resource Consumption | ThrottlerGuard on all public routes |
| API5 | Broken Function Level Authorization | RolesGuard on every admin route |
| API6 | Unrestricted Access to Sensitive Business Flows | Rate-limit auth & payment endpoints |
| API7 | Server-Side Request Forgery | Validate and whitelist any user-supplied URLs |
| API8 | Security Misconfiguration | Helmet, strict CORS, no `*` origins |
| API9 | Improper Inventory Management | Version all APIs (`/v1/`), deprecate explicitly (`Deprecation` / `Sunset`) |
| API10 | Unsafe Consumption of APIs | Validate and sanitize all third-party API responses |

---

## 6. SQL / NoSQL Injection Prevention

Injection attacks occur when untrusted input is embedded directly into a query. In this project Prisma is the only ORM permitted — raw queries are the primary risk surface.

---

### 6.1 Prisma — Safe by Default

Prisma's query builder **always uses parameterized queries** under the hood. As long as you use the standard API, you are protected:

```typescript
// ✅ Safe — Prisma parameterizes userId automatically
const user = await this.prisma.user.findUnique({
  where: { id: userId },
});

// ✅ Safe — string input is parameterized
const results = await this.prisma.product.findMany({
  where: { name: { contains: searchTerm } },
});
```

---

### 6.2 Raw Queries — Mandatory Parameterization

When `$queryRaw` or `$executeRaw` is required, **always use tagged template literals** (Prisma's `Prisma.sql`) — never string concatenation.

```typescript
import { Prisma } from '@prisma/client';

// ✅ Correct — tagged template, Prisma parameterizes the value
const result = await this.prisma.$queryRaw(
  Prisma.sql`SELECT * FROM "User" WHERE email = ${userInputEmail}`,
);

// ❌ NEVER do this — direct string interpolation = SQL injection
const result = await this.prisma.$queryRawUnsafe(
  `SELECT * FROM "User" WHERE email = '${userInputEmail}'`,
);
```

> **Rule:** `$queryRawUnsafe` and `$executeRawUnsafe` are **banned** unless the value is a fully controlled, non-user-supplied string (e.g., a hardcoded table name from an enum). Add an ESLint rule to flag usage.

---

### 6.3 ESLint Rule to Ban Unsafe Raw Queries

Add to the flat config (`eslint.config.mjs`) to catch `$queryRawUnsafe` / `$executeRawUnsafe` at lint time:

```javascript
// eslint.config.mjs
{
  files: ['**/*.ts'],
  rules: {
    'no-restricted-syntax': [
      'error',
      {
        selector: "CallExpression[callee.property.name='$queryRawUnsafe']",
        message: 'Use $queryRaw with a Prisma.sql tagged template instead.',
      },
      {
        selector: "CallExpression[callee.property.name='$executeRawUnsafe']",
        message: 'Use $executeRaw with a Prisma.sql tagged template instead.',
      },
    ],
  },
},
```

---

### 6.4 Input Validation as the First Defense Layer

All user-supplied strings that reach queries must first pass through `ValidationPipe` (see §4). Parameterized queries (§6.1–6.2) are what prevent injection; validation bounds size and shape:

```typescript
import { IsString, MaxLength } from 'class-validator';

export class SearchProductDto {
  @IsString()
  @MaxLength(100)          // Bound input length
  q!: string;              // Free text: do NOT restrict characters (Bangla names, O'Brien, ...)
}
```

| Rule | Why |
|---|---|
| `@MaxLength()` on all string inputs | Prevents long-payload / resource-exhaustion attacks |
| Allowlists for **identifiers** (sort fields, enum filters, slugs) | Values that select columns or code paths must be from a fixed set |
| No character allowlists on free text | They break real names and add no injection protection on top of parameterization |
| `whitelist` + `forbidNonWhitelisted` on `ValidationPipe` | Unknown fields are rejected before they reach the service/query layer |
| Escape `%` and `_` when passing user text to `LIKE` / `contains` | Prevents wildcard abuse and slow full scans |

---

## 7. Sensitive Data Masking in Logs

Log files are a frequent source of credential leakage. Passwords, tokens, card numbers, and PII must never appear in plain text in any log output — stdout, file, or external SIEM.

---

### 7.1 What Must Never Appear in Logs

| Field | Examples | Risk |
|---|---|---|
| Passwords | `password`, `currentPassword`, `newPassword` | Direct credential exposure |
| Tokens | `accessToken`, `refreshToken`, `apiKey` | Session hijacking |
| PII | `ssn`, `dateOfBirth`, `cardNumber` | GDPR / PCI DSS violation |
| Secrets | `JWT_SECRET`, `DATABASE_URL` | Full system compromise |

---

### 7.2 Global Log Interceptor — Mask Request Bodies

Create an interceptor that scrubs sensitive fields — at **any depth**, case-insensitively — before anything is written:

```typescript
// common/interceptors/log-masking.interceptor.ts
const SENSITIVE = /pass(word)?|token|secret|api[-_]?key|otp|pin|cvv|card(number)?|ssn|authorization|cookie/i;

export function maskDeep(value: unknown, depth = 0): unknown {
  if (depth > 8 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => maskDeep(v, depth + 1));
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, SENSITIVE.test(k) ? '[REDACTED]' : maskDeep(v, depth + 1)]),
  );
}

@Injectable()
export class LogMaskingInterceptor implements NestInterceptor {
  constructor(private readonly logger: LoggerService) {}

  intercept(ctx: ExecutionContext, next: CallHandler): Observable<unknown> {
    const req = ctx.switchToHttp().getRequest<Request>();
    const started = Date.now();
    this.logger.debug(`${req.method} ${req.originalUrl}`, 'HTTP', { body: maskDeep(req.body) });

    return next.handle().pipe(
      tap(() => this.logger.log(`${req.method} ${req.originalUrl} ${Date.now() - started}ms`, 'HTTP')),
    );
  }
}
```

Register through DI (so it gets the logger): `providers: [{ provide: APP_INTERCEPTOR, useClass: LogMaskingInterceptor }]`. Log bodies at `debug` level only — even masked bodies contain PII (emails, names).

---

### 7.3 Never Log Response Bodies Containing Tokens

When logging auth responses, mask the token fields:

```typescript
// ✅ Log only non-sensitive metadata
this.logger.log(`User ${userId} logged in from IP ${ip}`);

// ❌ Never log the token itself
this.logger.log(`Token issued: ${accessToken}`);
```

---

### 7.4 Environment Variables in Logs

Never log `process.env` dumps or `ConfigService` resolved values. If you need to confirm a config value, log only its presence:

```typescript
// ✅ Confirm value exists without revealing it
this.logger.log(`JWT_SECRET loaded: ${!!cfg.get('JWT_SECRET')}`);

// ❌ Never
this.logger.log(`JWT_SECRET = ${cfg.get('JWT_SECRET')}`);
```

---

## 8. Cookie Security

Refresh tokens stored in cookies are the most sensitive long-lived credential in the system. A single misconfigured cookie attribute can expose the entire session to theft or CSRF.

---

### 8.1 Required Cookie Attributes

| Attribute | Value | Why |
|---|---|---|
| `httpOnly` | `true` | JavaScript cannot read it — prevents XSS token theft |
| `secure` | `true` (always; browsers treat `localhost` as secure) | Cookie only sent over HTTPS — never over plain HTTP |
| `sameSite` | `'strict'` | Cookie not sent on cross-site requests — prevents CSRF |
| Name prefix | `__Host-` | Browser enforces `Secure`, `path=/` and no `Domain` — the cookie cannot be overwritten by a subdomain |
| `path` | `'/'` (required by `__Host-`) | Without the prefix, use the real versioned prefix (`'/v1/auth'`); `'/auth'` never matches `/v1/auth/...` |
| `maxAge` | refresh-token lifetime in ms | Cookie expires together with the refresh token |
| `domain` | omit (host-only) | Host-only is safest; set `COOKIE_DOMAIN` only if several subdomains must share the session |

---

### 8.2 Setting the Refresh Token Cookie

Cookies are HTTP, so they are set in the **interface layer** (a small helper used by the controller), never in a service:

```typescript
// interface/http/refresh-cookie.ts
export const REFRESH_COOKIE = '__Host-refresh';       // __Host- prefix: Secure, path=/, no Domain — browser-enforced
// If you need a narrower path, drop the prefix and use name 'refresh' + path '/v1/auth'.

export function setRefreshCookie(res: Response, refreshToken: string, maxAgeMs: number): void {
  res.cookie(REFRESH_COOKIE, refreshToken, {
    httpOnly: true,                 // ✅ No JS access
    secure: true,                   // ✅ HTTPS only (localhost is treated as secure by browsers)
    sameSite: 'strict',             // ✅ CSRF protection
    path: '/',                      // required by the __Host- prefix
    maxAge: maxAgeMs,               // ✅ same lifetime as the refresh token
  });
}

export function clearRefreshCookie(res: Response): void {
  res.clearCookie(REFRESH_COOKIE, { httpOnly: true, secure: true, sameSite: 'strict', path: '/' });
}
```

Call it from the controller after sign-in or refresh:

```typescript
// auth.controller.ts
@Post('sessions')
@HttpCode(HttpStatus.CREATED)
async signIn(@Body() dto: SignInDto, @Res({ passthrough: true }) res: Response): Promise<AccessTokenResponseDto> {
  const { tokens } = await this.authService.signIn(SignInCommand.fromInput(dto));
  setRefreshCookie(res, tokens.refreshToken, tokens.refreshExpiresInMs);
  return { accessToken: tokens.accessToken };          // access token in the body; refresh in the cookie
}
```

---

### 8.3 Reading the Refresh Token Cookie

```typescript
// auth.controller.ts — RefreshTokenGuard reads the cookie, verifies it and sets req.user
@Post('sessions/refresh')
@HttpCode(HttpStatus.OK)
@UseGuards(RefreshTokenGuard)
async refresh(@CurrentUser() session: AuthUser, @Res({ passthrough: true }) res: Response): Promise<AccessTokenResponseDto> {
  const { tokens } = await this.authService.refresh(RefreshTokenCommand.fromInput(session));
  setRefreshCookie(res, tokens.refreshToken, tokens.refreshExpiresInMs);   // rotate the cookie
  return { accessToken: tokens.accessToken };
}
```

---

### 8.4 Clearing the Cookie on Logout

Never just invalidate server-side — also explicitly clear the cookie so the browser removes it:

```typescript
// auth.controller.ts
@Delete('sessions/current')
@HttpCode(HttpStatus.NO_CONTENT)
@UseGuards(RefreshTokenGuard)
async signOut(@CurrentUser() session: AuthUser, @Res({ passthrough: true }) res: Response): Promise<void> {
  await this.authService.signOut(SignOutCommand.fromInput(session));   // ✅ awaited: revoke the session server-side
  clearRefreshCookie(res);                                             // ✅ same name/path/flags as when set
}
```

> **Rule:** The `path` passed to `clearCookie()` **must exactly match** the `path` used when the cookie was set. A mismatch means the browser will not remove the cookie.

---

### 8.5 Cookie vs. localStorage — Decision Rule

| Storage | XSS Safe | CSRF Safe | Use For |
|---|---|---|---|
| `HttpOnly` Cookie | ✅ Yes | ✅ With `SameSite=Strict` | **Refresh tokens** |
| `Authorization` header (memory) | ⚠️ Not readable after reload, but XSS can still use it while the page is open | ✅ Yes | **Access tokens** (short TTL) |
| `localStorage` | ❌ No | ✅ Yes | **Never for tokens** |
| `sessionStorage` | ❌ No | ✅ Yes | **Never for tokens** |

> **Rule:** Access tokens live in memory only (JavaScript variable, React state). Refresh tokens live in `HttpOnly` cookies only. Neither token type ever goes into `localStorage` or `sessionStorage`.

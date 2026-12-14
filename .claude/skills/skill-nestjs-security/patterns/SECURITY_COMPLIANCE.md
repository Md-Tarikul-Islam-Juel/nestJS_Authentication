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
      frameguard: { action: 'deny' },

      // Force HTTPS for 1 year; apply to all subdomains
      hsts: {
        maxAge: 31_536_000,       // 1 year in seconds
        includeSubDomains: true,
        preload: true,            // eligible for browser HSTS preload list
      },

      // Prevent MIME-type sniffing
      noSniff: true,

      // Block browsers from loading pages when XSS is detected (legacy browsers)
      xssFilter: true,

      // Stop browsers from inferring the content type
      contentTypeOptions: true,

      // Control referrer information sent with requests
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },

      // Disable Content-Security-Policy here — configure it separately
      // if you need a custom CSP per environment
      contentSecurityPolicy: false,
    }),
  );

  await app.listen(3000);
}
```

> **Why `contentSecurityPolicy: false`?**  
> Helmet's default CSP blocks all inline scripts, which breaks Swagger UI. Disable it globally and configure CSP separately only for routes that need it, or set it to a custom policy you have tested.

**Headers applied and their purpose:**

| Header | Value | Protects Against |
|---|---|---|
| `X-Frame-Options` | `DENY` | Clickjacking |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains; preload` | Protocol downgrade, cookie hijacking |
| `X-Content-Type-Options` | `nosniff` | MIME-type sniffing attacks |
| `X-XSS-Protection` | `1; mode=block` | Reflected XSS (legacy browsers) |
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
ALLOWED_ORIGINS=https://app.clemon.com,https://admin.clemon.com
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

      if (allowedOrigins.includes(requestOrigin)) {
        callback(null, true);
      } else {
        callback(new Error(`CORS blocked: origin '${requestOrigin}' is not allowed`));
      }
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
    exposedHeaders: ['X-Total-Count', 'X-Request-Id'],

    // Allow cookies and Authorization headers in cross-origin requests
    // ⚠️ Required when using HttpOnly refresh-token cookies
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
| `origin` | Dynamic validator function | Validates each request against the allowlist; rejects unknown origins with an error |
| `methods` | `GET POST PUT PATCH DELETE` | Explicitly whitelist only needed verbs |
| `allowedHeaders` | See above | Permit only headers the API actually consumes |
| `exposedHeaders` | `X-Total-Count, X-Request-Id` | Allow frontend to read pagination count and trace IDs |
| `credentials` | `true` | Required for `Authorization` header and HttpOnly cookies to pass cross-origin |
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

### 3.2 Module Setup — Named Tiers

Define **multiple named throttlers** so different endpoint tiers can reference them by name. Register in `AppModule`:

```typescript
// app.module.ts
import { ThrottlerModule, ThrottlerGuard } from '@nestjs/throttler';
import { APP_GUARD } from '@nestjs/core';

@Module({
  imports: [
    ThrottlerModule.forRoot([
      {
        name: 'global',    // General API traffic
        ttl: 60_000,       // 1 minute window
        limit: 60,         // 60 requests per minute
      },
      {
        name: 'auth',      // Sensitive auth endpoints
        ttl: 60_000,       // 1 minute window
        limit: 5,          // 5 attempts per minute (brute-force protection)
      },
      {
        name: 'heavy',     // Expensive search / export endpoints
        ttl: 60_000,
        limit: 10,
      },
    ]),
  ],
  providers: [
    {
      provide: APP_GUARD,
      useClass: ThrottlerGuard,   // Applied globally to every route
    },
  ],
})
export class AppModule {}
```

> **Default behavior:** Without a `@Throttle()` override, every route uses **all** defined throttlers (the most restrictive one wins). Override per-controller or per-handler as needed.

---

### 3.3 Per-Endpoint Overrides

#### Auth Controller — strict brute-force limit

```typescript
// auth.controller.ts
import { Throttle } from '@nestjs/throttler';

@Controller('auth')
export class AuthController {

  // Override: only apply the 'auth' tier (5 req/min) — drop the 'global' tier
  @Throttle({ auth: { ttl: 60_000, limit: 5 } })
  @Post('login')
  login(@Body() dto: LoginDto) { ... }

  @Throttle({ auth: { ttl: 60_000, limit: 5 } })
  @Post('register')
  register(@Body() dto: RegisterDto) { ... }

  @Throttle({ auth: { ttl: 60_000, limit: 3 } })
  @Post('verify-otp')
  verifyOtp(@Body() dto: OtpDto) { ... }
}
```

#### Heavy / Export Endpoints

```typescript
@Throttle({ heavy: { ttl: 60_000, limit: 10 } })
@Get('reports/export')
exportReport() { ... }
```

#### Skip Throttling Entirely (internal/admin-only routes)

```typescript
import { SkipThrottle } from '@nestjs/throttler';

@SkipThrottle()                         // Skip on entire controller
@Controller('internal/health')
export class HealthController { ... }

// Or skip a single handler
@SkipThrottle({ global: true })         // Skip only the 'global' throttler
@Get('status')
status() { ... }
```

---

### 3.4 Custom 429 Response with `Retry-After`

By default `ThrottlerGuard` throws a plain `ThrottlerException`. Override it to return a standards-compliant RFC 7807 response with a `Retry-After` header:

```typescript
// common/guards/throttler.guard.ts
import { ThrottlerGuard, ThrottlerException } from '@nestjs/throttler';
import { Injectable, ExecutionContext, HttpException, HttpStatus } from '@nestjs/common';

@Injectable()
export class CustomThrottlerGuard extends ThrottlerGuard {
  protected async throwThrottlingException(
    context: ExecutionContext,
    throttlerLimitDetail: { ttl: number; limit: number },
  ): Promise<void> {
    const response = context.switchToHttp().getResponse();
    const retryAfterSeconds = Math.ceil(throttlerLimitDetail.ttl / 1000);

    response.header('Retry-After', retryAfterSeconds);

    throw new HttpException(
      {
        type: 'https://api.clemon.com/errors/rate-limit-exceeded',
        title: 'Too Many Requests',
        status: HttpStatus.TOO_MANY_REQUESTS,
        detail: `Rate limit exceeded. Try again in ${retryAfterSeconds} seconds.`,
        retryAfter: retryAfterSeconds,
      },
      HttpStatus.TOO_MANY_REQUESTS,
    );
  }
}
```

Register `CustomThrottlerGuard` instead of `ThrottlerGuard` in `AppModule`:

```typescript
providers: [
  { provide: APP_GUARD, useClass: CustomThrottlerGuard },
],
```

---

### 3.5 Throttle Tier Strategy

| Tier | TTL | Limit | Apply To |
|---|---|---|---|
| `global` | 60s | 60 req | All routes (default) |
| `auth` | 60s | 5 req | `/auth/login`, `/auth/register`, `/auth/verify-otp` |
| `heavy` | 60s | 10 req | Report exports, bulk search, CSV downloads |

> **Rule:** Always tighten limits on any endpoint that touches credentials, OTPs, or triggers external calls. A single unauthenticated endpoint with no rate limit is an open door to DoS.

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
    transformOptions: { enableImplicitConversion: true },
  }),
);
```

All DTOs must use `class-validator` decorators:

```typescript
import { IsEmail, IsString, MinLength, MaxLength } from 'class-validator';

export class LoginDto {
  @IsEmail()
  email: string;

  @IsString()
  @MinLength(8)
  @MaxLength(72)
  password: string;
}
```


## 5. OWASP API Security Top 10 — Checklist

| # | Risk | Mitigation in this project |
|---|---|---|
| API1 | Broken Object Level Authorization | Always filter by `userId`/`orgId` in queries |
| API2 | Broken Authentication | Short TTL JWTs, HttpOnly refresh cookies |
| API3 | Broken Object Property Level Auth | Whitelist-only DTOs, mapper pattern |
| API4 | Unrestricted Resource Consumption | ThrottlerGuard on all public routes |
| API5 | Broken Function Level Authorization | RolesGuard on every admin route |
| API6 | Unrestricted Access to Sensitive Business Flows | Rate-limit auth & payment endpoints |
| API7 | Server-Side Request Forgery | Validate and whitelist any user-supplied URLs |
| API8 | Security Misconfiguration | Helmet, strict CORS, no `*` origins |
| API9 | Improper Inventory Management | Version all APIs (`/api/v1/`), deprecate explicitly |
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
import { Prisma } from 'src/platform/prisma/client'; // platform Prisma barrel (use relative path)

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

Add to `.eslintrc.js` to catch `$queryRawUnsafe` / `$executeRawUnsafe` at lint time:

```javascript
// .eslintrc.js
rules: {
  'no-restricted-syntax': [
    'error',
    {
      selector: "CallExpression[callee.property.name='$queryRawUnsafe']",
      message: 'Use $queryRaw with Prisma.sql tagged template instead.',
    },
    {
      selector: "CallExpression[callee.property.name='$executeRawUnsafe']",
      message: 'Use $executeRaw with Prisma.sql tagged template instead.',
    },
  ],
},
```

---

### 6.4 Input Validation as the First Defense Layer

All user-supplied strings that reach queries must first pass through `ValidationPipe` (see §4). Specific constraints to enforce:

```typescript
import { IsString, MaxLength, Matches } from 'class-validator';

export class SearchProductDto {
  @IsString()
  @MaxLength(100)                              // Bound input length
  @Matches(/^[\w\s\-.,]+$/, {                  // Allowlist safe characters only
    message: 'Search term contains invalid characters',
  })
  q: string;
}
```

| Rule | Why |
|---|---|
| `@MaxLength()` on all string inputs | Prevents long-payload attacks |
| `@Matches()` with character allowlist | Blocks special chars used in injections |
| `whitelist: true` on `ValidationPipe` | Strips unknown fields before they reach service/query layer |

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

Create an interceptor that scrubs sensitive fields from logged request bodies before they are written to any output:

```typescript
// common/interceptors/log-masking.interceptor.ts
import {
  Injectable, NestInterceptor, ExecutionContext,
  CallHandler, Logger,
} from '@nestjs/common';
import { Observable } from 'rxjs';
import { tap } from 'rxjs/operators';

const SENSITIVE_KEYS = new Set([
  'password', 'currentPassword', 'newPassword', 'confirmPassword',
  'accessToken', 'refreshToken', 'token', 'apiKey', 'secret',
  'cardNumber', 'cvv', 'ssn', 'pin',
]);

function maskObject(obj: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(obj).map(([key, value]) => [
      key,
      SENSITIVE_KEYS.has(key) ? '***REDACTED***' : value,
    ]),
  );
}

@Injectable()
export class LogMaskingInterceptor implements NestInterceptor {
  private readonly logger = new Logger('HTTP');

  intercept(ctx: ExecutionContext, next: CallHandler): Observable<unknown> {
    const req = ctx.switchToHttp().getRequest();
    const safeBody = req.body ? maskObject(req.body) : {};

    this.logger.log(
      `${req.method} ${req.url} — body: ${JSON.stringify(safeBody)}`,
    );

    return next.handle().pipe(
      tap(() =>
        this.logger.log(`${req.method} ${req.url} — completed`),
      ),
    );
  }
}
```

Register globally in `main.ts`:

```typescript
app.useGlobalInterceptors(new LogMaskingInterceptor());
```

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
| `secure` | `true` (production) | Cookie only sent over HTTPS — never over plain HTTP |
| `sameSite` | `'strict'` | Cookie not sent on cross-site requests — prevents CSRF |
| `path` | `'/auth'` | Cookie only sent to auth endpoints — reduces exposure surface |
| `maxAge` | `7 * 24 * 60 * 60 * 1000` | 7-day TTL matching refresh token lifetime |
| `domain` | `process.env.COOKIE_DOMAIN` | Shared across subdomains; read from env — never hardcode |

---

### 8.2 Setting the Refresh Token Cookie

```typescript
// auth.service.ts
setRefreshTokenCookie(response: Response, refreshToken: string): void {
  const isProduction = process.env.NODE_ENV === 'production';

  response.cookie('refreshToken', refreshToken, {
    httpOnly: true,                          // ✅ No JS access
    secure: isProduction,                    // ✅ HTTPS only in prod
    sameSite: 'strict',                      // ✅ CSRF protection
    path: '/auth',                           // ✅ Scoped to auth routes only
    maxAge: 7 * 24 * 60 * 60 * 1000,        // ✅ 7 days in ms
    domain: isProduction ? process.env.COOKIE_DOMAIN : undefined,  // e.g. '.yourdomain.com'
  });
}
```

Call this from the controller after successful login or token refresh:

```typescript
// auth.controller.ts
@Post('login')
async login(@Body() dto: LoginDto, @Res({ passthrough: true }) res: Response) {
  const { accessToken, refreshToken } = await this.authService.login(dto);
  this.authService.setRefreshTokenCookie(res, refreshToken);
  return { accessToken };   // Access token goes in response body; refresh in cookie
}
```

---

### 8.3 Reading the Refresh Token Cookie

```typescript
// auth.controller.ts
@Post('refresh')
async refresh(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
  const token = req.cookies?.['refreshToken'];
  if (!token) throw new UnauthorizedException('Refresh token missing');

  const { accessToken, refreshToken } = await this.authService.refreshTokens(token);
  this.authService.setRefreshTokenCookie(res, refreshToken);  // Rotate the cookie
  return { accessToken };
}
```

---

### 8.4 Clearing the Cookie on Logout

Never just invalidate server-side — also explicitly clear the cookie so the browser removes it:

```typescript
// auth.controller.ts
@Post('logout')
logout(@Req() req: Request, @Res({ passthrough: true }) res: Response) {
  const token = req.cookies?.['refreshToken'];
  if (token) {
    this.authService.revokeRefreshToken(token);   // Invalidate in DB
  }

  res.clearCookie('refreshToken', {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: '/auth',   // Must match the path used when setting
  });

  return { success: true };
}
```

> **Rule:** The `path` passed to `clearCookie()` **must exactly match** the `path` used when the cookie was set. A mismatch means the browser will not remove the cookie.

---

### 8.5 Cookie vs. localStorage — Decision Rule

| Storage | XSS Safe | CSRF Safe | Use For |
|---|---|---|---|
| `HttpOnly` Cookie | ✅ Yes | ✅ With `SameSite=Strict` | **Refresh tokens** |
| `Authorization` header (memory) | ✅ Yes | ✅ Yes | **Access tokens** |
| `localStorage` | ❌ No | ✅ Yes | **Never for tokens** |
| `sessionStorage` | ❌ No | ✅ Yes | **Never for tokens** |

> **Rule:** Access tokens live in memory only (JavaScript variable, React state). Refresh tokens live in `HttpOnly` cookies only. Neither token type ever goes into `localStorage` or `sessionStorage`.

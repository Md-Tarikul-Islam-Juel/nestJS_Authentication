---
name: controller
description: Controller patterns - REST endpoints, guards, throttling for NestJS Clean Architecture
---

# Controller Pattern

Controllers handle HTTP only: validate input, attach auth context, delegate to **one service method**.

## Location
`src/modules/{module}/interface/controllers/{resource}.controller.ts`

## Basic Controller

```typescript
// interface/controllers/auth.controller.ts
const STRICT_LIMIT = {default: {limit: 5, ttl: 60_000}};
const NO_STORE = ['Cache-Control', 'no-store'] as const;

@ApiTags('Auth')
@Controller({path: AUTH_ROUTES.BASE, version: [API_VERSIONS.V1, API_VERSIONS.V2]})
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  // Public, brute-forceable → per-route throttle; returns tokens → no-store
  @Post(AUTH_ROUTES.SIGNIN)
  @HttpCode(HttpStatus.OK)
  @Throttle(STRICT_LIMIT)
  @Header(...NO_STORE)
  @ApiDoc(authSwagger.signin)
  signin(@Body() dto: SigninDto): Promise<SigninSuccessResponseDto> {
    return this.authService.signIn(dto);
  }

  // Authenticated: guard + @CurrentUser() for the token payload (never @Req())
  @Post(AUTH_ROUTES.CHANGE_PASSWORD)
  @HttpCode(HttpStatus.OK)
  @UseGuards(AccessTokenGuard)
  @UseInterceptors(TrackLastActivityInterceptor)
  @ApiDoc(authSwagger.changePassword)
  changePassword(@Body() dto: ChangePasswordDto, @CurrentUser() user: AuthUser): Promise<ChangePasswordSuccessResponseDto> {
    return this.authService.changePassword(dto, user);
  }
}
```

## Best Practices

1. **Delegate to Service ONLY** - Never inject a use case or repository into a controller.
2. **DTO in, auth context in** - Pass the validated DTO plus `@CurrentUser()` to the service; the service builds the Command.
3. **Return the success shape** - Return type is the success response DTO; failures are thrown as `DomainError`s and rendered by the global `ProblemDetailsFilter`.
4. **Routing Constants** - `AUTH_ROUTES.*`, never string literals.
5. **Versioning** - Versions are set once on `@Controller({version})`; add `@Version('2')` on a single handler only when that route has a breaking change.
6. **Swagger** - `@ApiDoc(xSwagger.op)` from `interface/swagger/x.swagger.ts`; document every error status. Guarded routes set `bearerAuth: true`.
7. **Explicit status** - Always `@HttpCode()` on POST/PATCH/DELETE.
8. **Guards & throttling** - `@UseGuards(...)` for auth; `@Throttle(...)` on public auth/OTP routes.
9. **Token responses** - `@Header('Cache-Control', 'no-store')` on every handler that returns tokens.
10. **Interceptors per route** - Apply `TrackLastActivityInterceptor` only where a user exists (guarded routes).
11. **No business logic, no try/catch** - Thin handlers, usually one line.
12. **Handler names are the Swagger operationId** - Renaming a handler changes generated client code.

## Do's and Don'ts

| Do                                          | Don't                                         |
| ------------------------------------------- | --------------------------------------------- |
| ✅ Use DTOs for validation                  | ❌ Read `@Req()` / cast `req.user`            |
| ✅ Use `@CurrentUser()` for the auth user   | ❌ Re-check auth inside the handler           |
| ✅ Delegate ONLY to the service             | ❌ Call use cases or repositories directly    |
| ✅ Use route constants and `@ApiDoc()`      | ❌ Hardcode routes / inline raw Swagger       |
| ✅ Set `@HttpCode()` explicitly             | ❌ Return 200 for a failure                   |
| ✅ Throttle public auth/OTP routes          | ❌ Leave brute-forceable routes unlimited     |
| ✅ `no-store` on token responses            | ❌ Let proxies/browsers cache tokens          |
| ✅ Let the global filter format errors      | ❌ try/catch and build error bodies manually  |

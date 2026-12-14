# Final Review Audit — Organization RBAC (features 00–10)

## Security (STRIDE) — enforced
- **AuthN** — JWT (access/refresh, optional JWE) via `AccessTokenStrategy`.
- **AuthZ** — org membership + `organization.manage`/`organization.read` checks in every service; last-`ORG_SUPER_ADMIN` protection on changeRole/remove/deactivate.
- **Tenant isolation** — `X-Organization-Id`/URL `:orgId` scoped; membership verified against the org in the URL path.
- **Privilege escalation** — platform/cross-org roles rejected; `r001` assignable only by an existing owner.
- **Injection** — class-validator DTOs + `GlobalApiRequestSanitizer`.
- **Self-lockout** — DENY override on own wildcard/`organization.manage` blocked.

## Performance
- `RbacService` resolution is ~7 queries/request. **Deferred:** Redis cache (`rbac:{userId}:{orgId}`) — needs Redis wiring; recommend before high traffic.
- ORG_SUPER_ADMIN short-circuit keeps the common owner path to one query.

## Cleanup done (this pass)
- Removed dead `super-admin-guard.extension.ts` (was enforcing `userBusiness`, now unused) and its `$extends` in `PrismaService`.

## Cleanup deferred (need a migration / risk)
- Drop `UserBusiness` model + `BusinessRole` enum (still read by the signup backfill for legacy data).
- Remove `User.role` string + `UserRole` GQL enum (unused for authz; GraphQL schema touches).
- Consolidate the two JWT strategy stacks (`AccessTokenStrategy` vs `JweJwtAccessTokenStrategy`) — behavior is correct, consolidation is cosmetic/risk.

## Verification
- `nest build` EXIT=0; `ng build` EXIT=0.
- All endpoints curl-verified per feature (org, member, role, group, invitation, override, audit, matrix, user-groups, lifecycle).

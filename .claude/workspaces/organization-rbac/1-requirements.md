# Requirements — Feature 00 (Setup & Foundation)

## BDD scenarios
- **Given** a fresh DB, **when** the app boots, **then** 10 roles / 10 resources / 6 actions / 4 scopes / ≥44 permissions / 8 groups are seeded idempotently.
- **Given** existing businesses without an org, **when** the app boots, **then** one Organization is created per owner and their businesses are attached, with `UserOrganization` mapping (SUPER_ADMIN→r001, ADMIN→r002).
- **Given** a new signup, **when** registration runs, **then** an Organization + `UserOrganization(r001)` are created (no Business auto-created).
- **Given** an authenticated member, **when** `GET /users/me/permissions` is called with `X-Organization-Id`, **then** their resolved permissions + roles are returned.
- **Given** a request to an org-scoped route, **when** `X-Organization-Id` is missing, **then** 400; when the caller is not a member, **then** 403.
- **Given** a member lacking a required permission, **when** they hit a `@RequirePermissions` route, **then** 403 + `PERMISSION_DENIED` log.

## Non-functional
- Idempotent seeding (re-runs are no-ops).
- Backfill wrapped in try/catch; safe against pre-existing orgs.

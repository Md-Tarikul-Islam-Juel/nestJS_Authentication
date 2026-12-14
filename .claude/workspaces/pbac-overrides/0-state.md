# Flight Recorder — pbac-overrides (feature 06)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | BDD scenarios |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | PermissionOverrideModule + override builder UI |
| N7 Test Runner | ✅ | builds green; curl round-trip verified |

## Backend
- PermissionOverrideService: list/create/revoke (upsert on unique [user,org,permission], hard-delete revoke).
- Controller: GET/POST/DELETE /organizations/:orgId/users/:userId/overrides.

## Frontend
- PermissionOverride entity + OverrideService, member-overrides page (list + add + revoke), members menu "Permission Overrides" + route.

## Verified (curl)
- create DENY business.create → list shows it → revoke 204 → empty.

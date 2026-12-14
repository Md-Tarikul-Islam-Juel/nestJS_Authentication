# Flight Recorder — permission-audit (feature 07)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | BDD scenarios |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | audit endpoint + my-permissions/audit UI |
| N7 Test Runner | ✅ | builds green; audit endpoint verified |

## Backend
- MePermissionsService.getAudit: source trace (role→group→permission, direct, user-group, override).
- GET /users/me/permissions/audit endpoint.

## Frontend
- PermissionStore.auditPermissions + loadAudit.
- MyPermissionsComponent (grouped by resource) + PermissionAuditComponent (table).
- Added as "My Permissions" + "Permission Audit" tabs in /users.

## Verified (curl)
- audit returns [{resource:"*", action:"*", status:ALLOWED, source:"role:ORG_SUPER_ADMIN (direct)"}].

## Limitation
- audit does not expand wildcards; ORG_SUPER_ADMIN shows `*.*` (direct) as one entry.

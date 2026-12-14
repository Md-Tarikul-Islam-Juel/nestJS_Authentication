# Flight Recorder — permission-matrix (feature 10)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | BDD scenarios |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | getRole status + updateRole permissionIds + matrix UI |
| N7 Test Runner | ✅ | builds green; curl round-trip verified |

## Backend
- RoleService.getRole now returns permissions with status (direct/group/inherited).
- RoleService.updateRole accepts permissionIds (replaces direct RolePermission).
- UpdateRoleRequestDto + controller type updated.

## Frontend
- RolePermissionState entity + RoleService types.
- PermissionMatrixComponent (resource × action grid, direct/group/inherited states, toggle + save, read-only for system roles).
- Roles menu "Permission Matrix" + route.

## Verified (curl)
- create custom role → getRole [] → PATCH permissionIds → getRole [{business.create, direct}].

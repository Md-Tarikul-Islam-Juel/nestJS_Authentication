# Flight Recorder — role-management (feature 03)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | BDD scenarios |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | RoleModule (backend) + roles UI (frontend) |
| N7 Test Runner | ✅ | `nest build` + `ng build` green; CRUD round-trip verified |

## Backend (RoleModule)
- RoleService: list/create/get/update/delete custom roles.
- create → ORG_SUPER_ADMIN only; update/delete → organization.manage.
- system roles immutable; parent-role validation; delete reassigns members to VIEWER.
- RoleController: GET/POST/GET:id/PATCH/DELETE /organizations/:orgId/roles.
- Moved listRoles out of OrganizationService (no duplicate route).

## Frontend
- Role entity + RoleService + roles list + create/edit dialog + route + sidebar.

## Verified (curl)
- create custom role → list shows it → delete 204 → gone.

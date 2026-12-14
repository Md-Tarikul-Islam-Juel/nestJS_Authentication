# Flight Recorder — permission-groups (feature 04)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | BDD scenarios |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | PermissionGroupModule + groups UI |
| N7 Test Runner | ✅ | builds green; curl round-trip verified |

## Backend
- PermissionGroupService: list/get/create/update/delete groups; add/remove permissions; assign/remove group-to-role; list permission catalog.
- System groups (organizationId null) immutable; custom groups org-scoped.
- Controller: GET groups, GET groups/:id, GET permissions, POST/PATCH/DELETE groups, POST/DELETE group permissions, POST/DELETE role-group.

## Frontend
- PermissionGroup + Permission entities, GroupService, groups list, edit-group dialog (permission checkboxes with diff), route + sidebar.

## Verified (curl)
- create group → list → add permissions → assign to role → delete (204s).

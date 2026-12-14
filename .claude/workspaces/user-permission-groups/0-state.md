# Flight Recorder — user-permission-groups (feature 08)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | BDD scenarios |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | user←group endpoints + member-groups UI |
| N7 Test Runner | ✅ | builds green; curl round-trip verified |

## Backend
- PermissionGroupService: listUserGroups / assignGroupToUser / removeGroupFromUser.
- Controller: GET/POST/DELETE /organizations/:orgId/users/:userId/groups.
- AssignUserGroupRequestDto {groupId, effect, expiresAt?}.

## Frontend
- UserGroupAssignment entity + GroupService methods, member-groups page (list/add/remove), members menu + route.

## Verified (curl)
- create group → assign DENY → list shows → remove.

# Flight Recorder — member-management (feature 02)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | 1-requirements.md |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | MemberModule + member UI |
| N7 Test Runner | ✅ | `nest build` + `ng build` green; curl verified |

## Scope
- Backend: MemberService (list/changeRole/removeMember + last-SUPER_ADMIN + role validation), MemberController, DTO, module.
- Roles list endpoint (feature 03 slice) pulled forward for the change-role dialog.
- Frontend: Member entity, MemberService, members list, change-role dialog, route + sidebar.

## Deferred
- Custom roles (feature 03) — dialog only lists system roles for now.
- Invitation (feature 05).

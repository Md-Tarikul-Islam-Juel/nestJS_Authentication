# Flight Recorder — membership-lifecycle (feature 09)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | BDD scenarios |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | setStatus/setExpiry + member list status + UI |
| N7 Test Runner | ✅ | builds green; curl verified |

## Backend
- MemberService.setStatus (deactivate/activate, last-super-admin guard) + setExpiry (set/clear).
- listMembers now returns status (ACTIVE/DEACTIVATED) by including soft-deleted members.
- Controller: PATCH /members/:userId/status + /expiry.

## Frontend
- Member entity + service methods; member card shows status + expiry; menu Deactivate/Activate + Set Expiry.

## Verified (curl)
- list → status ACTIVE; set expiry → 200; list shows expiresAt; clear → 200.

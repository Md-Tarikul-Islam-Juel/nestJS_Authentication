# Flight Recorder — invitation-flow (feature 05)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | BDD scenarios |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | InvitationModule + invitation UI |
| N7 Test Runner | ✅ | builds green; curl validation verified |

## Backend
- InvitationService: invite / listForOrg / listForMe / accept / reject / revoke.
- Validation: invitee 404, already-member 400, duplicate PENDING 400, role validation.
- Two controllers: OrganizationInvitationController (admin) + MeInvitationController (invitee).
- Email enqueue deferred (TODO).

## Frontend
- Invitation entity + service, invite dialog, admin invitations tab (in /users), my-invitations page + route + sidebar.

## Verified (curl)
- bogus email → 404; invite self → 400; lists → [].
- Full invite→accept needs a second user (frontend test).

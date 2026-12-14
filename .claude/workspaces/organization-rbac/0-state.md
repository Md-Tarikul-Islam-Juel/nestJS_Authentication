# Flight Recorder — organization-rbac (feature 00)

| Node | Status | Notes |
|------|--------|-------|
| N0 Orchestrator | ✅ | workspace created |
| N1 Requirements | ✅ | 1-requirements.md |
| N2 Database | ✅ | schema + migration `add_organization_rbac` applied |
| N3 Planning | ✅ | 2-tasks.md |
| N4 Code Writer | ✅ | rbac core + me-permissions + signup rewire + backfill |
| N7 Test Runner | ✅ | `nest build` EXIT=0; boot seeded + backfilled + sync OK |

## Decisions
- Tenant = Organization; one user → many orgs (per-org role).
- Signup auto-creates first org + `UserOrganization(r001)` only (no auto Business).
- `Business.organizationId` nullable during transition (make required in feature 16).
- Platform roles seeded but not assigned (feature 11).
- create-business → current-org wiring deferred to feature 01.

## Deferred (not in feature 00)
- Apply guards to existing feature controllers (features 01–07).
- create-business organizationId threading.
- Platform role assignment + UI.

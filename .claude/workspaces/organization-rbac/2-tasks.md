# Tasks — Feature 00

- [x] Prisma: RBAC enums + models + relations; `prisma validate` + `generate`
- [x] Migration `add_organization_rbac` (create-only → applied)
- [x] Decorators: RequirePermissions / RequireRoles / Public / CurrentOrganizationId
- [x] Guards: OrgContext / Membership / Roles / Permission
- [x] RbacService (resolution engine)
- [x] RbacSeedService (roles/resources/actions/scopes/permissions/groups + backfill)
- [x] PermissionSyncService (decorator auto-discovery)
- [x] RbacModule + index + app.module registration
- [x] MePermissionsModule (`GET /users/me/permissions`)
- [x] register-user.use-case rewire (org + membership + business)
- [x] `nest build` green + boot verification

## Deferred
- [ ] create-business → current-org (feature 01)
- [ ] Apply guards to feature controllers (features 01–07)
- [ ] Platform role assignment (feature 11)

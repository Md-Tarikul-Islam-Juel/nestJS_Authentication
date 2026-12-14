# Commit Summary — Organization RBAC

Suggested conventional commits (one per feature, not yet committed):

```
feat(rbac): add organization-tenant RBAC foundation (00)
feat(org): add organization CRUD + org context (01)
feat(members): add member management (02)
feat(roles): add custom role CRUD (03)
feat(permission-groups): add permission group management (04)
feat(invitations): add organization invitation flow (05)
feat(pbac): add permission overrides (06)
feat(audit): add permission audit (07)
feat(user-permission-groups): add direct user←group assignment (08)
feat(membership): add lifecycle (deactivate/reactivate/expiry) (09)
feat(matrix): add permission matrix editor (10)
chore(cleanup): remove dead super-admin-guard extension (16)
```

## Decisions (ADR)
- **D1** Tenant = `Organization` above `Business`; one user → many orgs.
- **D1b** Signup auto-creates first org (+`UserOrganization(r001)`), no auto business.
- **D6** Org context via `X-Organization-Id` header / URL `:orgId`.
- **D7** Real-time DB permission resolution (no JWT claims).

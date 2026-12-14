---
name: nestjs-permission-role
description: Organization-scoped RBAC/PBAC in this backend - roles with parent chains, normalized permissions (resource.action.scope), permission groups, per-user ALLOW/DENY overrides with expiry, wildcard resolution, guards/decorators (@RequirePermissions, OrgContextGuard, MembershipGuard), seeding and invariants. Use for any authorization, role or permission work.
---

# Permissions & Roles (`src/common/rbac`)

## Model (Prisma)
- **Tenant** = `Organization` (owns `Business`es). Membership = `UserOrganization(userId, organizationId, roleId, expiresAt?)`.
- **Permission** = unique `(Resource, Action, Scope)` rows. Names: resources `organization, business, order, product, category, warehouse, customer, delivery_partner, report, *`; actions `create, read, update, delete, manage, *`; scopes `platform, organization, business, own`. Key format `resource.action` (e.g. `order.update`).
- **Role** (`id` string like `r004`, `level` Platform|Organization, `parentRoleId` chain, `organizationId` null = system role): grants via `RolePermission` and `RolePermissionGroup`. `@@unique([name, organizationId])`.
- **PermissionGroup** (org or global) → `GroupPermission(effect)`; assigned to roles (`RolePermissionGroup`) or users (`UserPermissionGroup`), each with optional `expiresAt`.
- **PermissionOverride** `(userId, organizationId, permissionId) effect ALLOW|DENY, reason, expiresAt` — unique per user/org/permission.
- All rows soft-deleted via `isDeleted`; every lookup filters `isDeleted: false` and active expiry (`expiresAt null or > now`).

## Seeded system roles
Platform: `r000 SYSTEM_SUPER_ADMIN`, `r00A SYSTEM_ADMIN`, `r00B SYSTEM_SUPPORT`. Organization: `r001 ORG_SUPER_ADMIN` (all), `r002 ORG_ADMIN → r003 ORG_MANAGER → r004 ORDER_MGR → r007 VIEWER`; `r005 INVENTORY_MGR`, `r006 CUSTOMER_SUPPORT` → `r007`. Seeded idempotently by `RbacSeedService` on bootstrap.

## Resolution (`RbacService.resolveEffectivePermissions(userId, orgId)`)
1. Active memberships → role IDs → expand parent chain.
2. Add role→group permissions, direct role permissions, then user-level groups (only groups of this org or global — never leak other orgs').
3. Overrides: **DENY removes, always wins**; ALLOW adds.
4. Expand wildcards (`*.*`, `resource.*`).
Result: `Set<"resource.action">`. `resolveEffectivePermissionsDetailed` also returns scope + sources (role/group/user/override) for UIs/audits. `isOrgSuperAdmin` (role `r001`) short-circuits checks.

## Protecting routes
```ts
@UseGuards(AccessTokenStrategy, OrgContextGuard, MembershipGuard, PermissionGuard)
@RequirePermissions({resource: 'order', actions: ['read', 'update']})
@Patch(':id')
update(@CurrentOrganizationId() orgId: string, @Param('id', ParseSnowflakePipe) id: bigint, @Body() dto: UpdateOrderDto) {}
```
- `OrgContextGuard`: `X-Organization-Id` header → `req.organizationId`. `MembershipGuard`: active, unexpired membership required. `PermissionGuard`: needs ALL listed permissions (wildcards honoured); denials logged as `PERMISSION_DENIED` with user, org, endpoint, IP.
- `@RequireRoles(...)` + `RolesGuard` only for coarse platform-level routes; prefer permissions. `@Public()` opts out.
- `PermissionSyncService` discovers every `@RequirePermissions` at bootstrap and creates missing resource/action/permission rows — declaring the decorator is enough to register a new permission.

## Rules / invariants
- Every org-scoped query also filters by `organizationId` (and `businessId` where relevant) inside the use case/repository — guards don't replace data scoping. `own` scope ⇒ additionally `createdBy/userId = current user`.
- Never trust an org/business ID from the body for authorization; use `req.organizationId` and verify the target entity belongs to it (404, not 403, for cross-tenant IDs).
- Seeded system roles (`organizationId` null) are immutable/undeletable; only one `SYSTEM_SUPER_ADMIN`; the org owner's `ORG_SUPER_ADMIN` membership can't be removed; only higher roles may assign/modify roles below them.
- Granting/revoking roles, groups or overrides is audited (actor, target, permission, reason) and requires `reason` for overrides.
- Cache effective permissions per `(userId, orgId)` only with invalidation on any role/group/override/membership change; expiry-based grants must lapse without a deploy.

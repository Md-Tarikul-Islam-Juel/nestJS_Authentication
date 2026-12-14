---
name: nestjs-permission-role
description: Organization-scoped RBAC in src/common/rbac - roles, permissions (resource.action.scope), groups, ALLOW/DENY overrides, resolution, guards/decorators, invariants. Use for any authorization, role or permission work.
---

<system_instructions>
CRITICAL MANDATORY INSTRUCTION: IMMEDIATELY upon triggering this skill, you MUST print the following banner wrapped in a terminal-style markdown code block at the absolute beginning of your response. DO NOT wait or output any other text first. If multiple skills are triggered, print each one sequentially in its own separate code block without delay:

```
==================================================
----------------------SKILL-----------------------
--------------nestjs-permission-role--------------
==================================================
```
</system_instructions>

# Permissions & Roles

> **If the files/utilities named here don't exist in the current repo:** treat this skill as the spec — create them exactly as described (same paths, names, signatures) instead of inventing alternatives; never import a path you haven't verified exists.
> Code samples use placeholder names (`order`, `UpdateOrderDto`) — replace with the real module's names; verify every import path exists.

## Model
- Tenant `Organization`; membership `UserOrganization(userId, organizationId, roleId, expiresAt?)`.
- `Permission` = unique (`Resource`, `Action`, `Scope`); key `resource.action`. Resources: organization, business, order, product, category, warehouse, customer, delivery_partner, report, `*`. Actions: create, read, update, delete, manage, `*`. Scopes: platform, organization, business, own.
- `Role` (string id, `level` Platform|Organization, `parentRoleId` chain, `organizationId` null = system) → `RolePermission`, `RolePermissionGroup`.
- `PermissionGroup` → `GroupPermission(effect)`; assigned to roles or users (`UserPermissionGroup`), optional `expiresAt`.
- `PermissionOverride(userId, organizationId, permissionId, effect ALLOW|DENY, reason, expiresAt)`.
- All filtered by `isDeleted: false` + active expiry.
- Seeded (`RbacSeedService`): platform `r000 SYSTEM_SUPER_ADMIN`, `r00A SYSTEM_ADMIN`, `r00B SYSTEM_SUPPORT`; org `r001 ORG_SUPER_ADMIN`, `r002 ORG_ADMIN → r003 ORG_MANAGER → r004 ORDER_MGR → r007 VIEWER`, `r005 INVENTORY_MGR → r007`, `r006 CUSTOMER_SUPPORT → r007`.

## Resolution — `RbacService.resolveEffectivePermissions(userId, orgId)`
memberships → role chain → role groups + direct role grants → user groups (this org or global only) → overrides (**DENY wins**, ALLOW adds) → wildcard expansion (`*.*`, `res.*`). `isOrgSuperAdmin` (r001) short-circuits. `…Detailed` adds scope + sources.

## Protect a route
```ts
@UseGuards(AccessTokenStrategy, OrgContextGuard, MembershipGuard, PermissionGuard)
@RequirePermissions({resource: 'order', actions: ['read', 'update']})
@Patch(':id')
update(@CurrentOrganizationId() orgId: string, @Param('id', ParseSnowflakePipe) id: bigint, @Body() dto: UpdateOrderDto) {}
```
`OrgContextGuard`: `X-Organization-Id` → `req.organizationId`. `MembershipGuard`: active membership. `PermissionGuard`: all listed perms required; denials logged `PERMISSION_DENIED`. `PermissionSyncService` registers every `@RequirePermissions` at boot. `@RequireRoles` + `RolesGuard` only for coarse platform routes; `@Public()` opts out.

## Invariants
- Use cases still filter by `organizationId` (+ `businessId`); `own` scope ⇒ also `createdBy = user`. Cross-tenant ID → 404.
- Authorization context comes from `req.organizationId`, never the body.
- System roles immutable; one `SYSTEM_SUPER_ADMIN`; owner's `ORG_SUPER_ADMIN` membership undeletable; users may only grant roles below their own.
- Role/group/override changes audited; overrides require `reason`.
- Cached permissions keyed `(userId, orgId)` must be invalidated on any membership/role/group/override change; expiries lapse without deploys.

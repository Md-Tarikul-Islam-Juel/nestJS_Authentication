# Requirements — Feature 02 (Member Management)

## BDD
- Given a member with `organization.manage`, when they GET members, then the org's members with roles are listed.
- Given a member, when role changed to a valid role set, then old memberships are replaced (union preserved).
- Given the last ORG_SUPER_ADMIN, when demoted/removed, then 400.
- Given a non-manage member, when listing/changing members, then 403.
- Given a platform role or cross-org custom role, when assigned, then 400.

## Rules
- `organization.manage` required for all member actions.
- `r001` assignable only by an existing ORG_SUPER_ADMIN.
- Last SUPER_ADMIN protected.

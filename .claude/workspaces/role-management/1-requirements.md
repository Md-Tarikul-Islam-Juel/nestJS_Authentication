# Requirements — Feature 03 (Role Management)

## BDD
- Given ORG_SUPER_ADMIN, when they create a custom role with a valid parent, then it's created (org-scoped).
- Given a non-super-admin, when creating a custom role, then 403.
- Given a member with organization.manage, when updating/deleting a custom role, then allowed.
- Given a system role, when updating/deleting, then 400.
- Given a custom role in use, when deleted, then members are reassigned to VIEWER.
- Given a platform/cross-org parent, when creating/updating, then 400.

## Rules
- Custom role: id `r<snowflake>`, level Organization, organizationId = org.
- Parent must be a system org role or custom role in same org.
- System roles (organizationId null) immutable.

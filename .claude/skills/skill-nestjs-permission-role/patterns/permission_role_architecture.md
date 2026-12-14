# Permission & Role Architecture Guide

## 1. Business Domain Overview

### Entity Hierarchy

```
Platform (Global)
│
├── User           (global account — can work in multiple Businesses)
│
└── Business       (top-level tenant, e.g., "PRAN Foods")
    │
    ├── Product         (belongs to Business, shared across all Shops)
    │   └── Variant         (belongs to Product — SKU-level item)
    │
    ├── Category        (belongs to Business — product categorization)
    │
    ├── DeliveryPartner (belongs to Business — courier config)
    │
    ├── Shop            (belongs to Business, e.g., "Dhaka Outlet")
    │   ├── Customer        (belongs to Shop — unique per phone+shop)
    │   │   └── CustomerAddress  (belongs to Customer)
    │   ├── Order           (belongs to Shop + Customer)
    │   │   ├── OrderLineItem   (belongs to Order + Variant)
    │   │   └── CourierState    (belongs to Order — 1:1 tracking)
    │   ├── ShopVariant         (join: Shop ↔ Variant — which variants are sold here)
    │   └── ShopDeliveryPartner (join: Shop ↔ DeliveryPartner — which couriers serve this shop)
    │
    └── Warehouse       (belongs to Business, e.g., "Dhaka Central")
        ├── WarehouseInventory  (belongs to Warehouse + Variant — stock levels)
        ├── DamageReport        (belongs to Variant — reported at warehouse level)
        └── ShopWarehouse       (join: Shop ↔ Warehouse — which shops are linked)
```

### Prisma Model → Scope Mapping

Every model belongs to exactly one scope level. This determines **which role level** can access it.

| Prisma Model | Scope Owner | Foreign Key | Permission Implications |
|--------------|-------------|-------------|------------------------|
| `User` | **Global** | — | Platform-level. Not owned by any Business. |
| `Media` | **Global** | `userId → User` | Per-user media quota. Not business-scoped. |
| `Business` | **Global** | `ownerId → User` | Top-level tenant. Owner gets auto Business Super Admin. |
| `Product` | **Business** | `businessId → Business` | Shared across all Shops. Shop roles get `product:read` only. |
| `Variant` | **Business** | `productId → Product` | Inherits scope from Product → Business. |
| `Category` | **Business** | `businessId → Business` | Business-wide product categorization. |
| `DeliveryPartner` | **Business** | `businessId → Business` | Courier config at Business level. |
| `Shop` | **Business** | `businessId → Business` | Child of Business. Has its own customers & orders. |
| `Customer` | **Shop** | `shopId → Shop` | Unique per `phoneNumber + shopId`. Business roles aggregate across shops. |
| `CustomerAddress` | **Shop** | `customerId → Customer` | Inherits scope from Customer → Shop. |
| `Order` | **Shop** | `shopId → Shop` | Created at Shop level. Contains line items & courier state. |
| `OrderLineItem` | **Shop** | `orderId → Order` | Inherits scope from Order → Shop. |
| `CourierState` | **Shop** | `orderId → Order` (1:1) | Tracking state per order. |
| `Warehouse` | **Business** | `businessId → Business` | Inventory storage location. |
| `WarehouseInventory` | **Warehouse** | `warehouseId → Warehouse` | Stock levels per variant per warehouse. |
| `DamageReport` | **Warehouse** | `variantId → Variant` | Damage tracking at warehouse level. |

### Join Tables (Many-to-Many)

| Join Table | Links | Purpose |
|------------|-------|---------|
| `ShopVariant` | `Shop ↔ Variant` | Which product variants are available in which shop |
| `ShopWarehouse` | `Shop ↔ Warehouse` | Which warehouses supply which shops (enables linked access) |
| `ShopDeliveryPartner` | `Shop ↔ DeliveryPartner` | Which courier partners serve which shop |
| `ProductCategory` | `Product ↔ Category` | Product categorization |

### Data Ownership Chain (for permission resolution)

```
// --- Shop chain ---
Order             → Shop → Business → User (owner)
OrderLineItem     → Order → Shop → Business → User (owner)
CourierState      → Order → Shop → Business → User (owner)
Customer          → Shop → Business → User (owner)
CustomerAddress   → Customer → Shop → Business → User (owner)
ShopVariant       → Shop → Business → User (owner)
ShopDeliveryPartner → Shop → Business → User (owner)

// --- Warehouse chain ---
Warehouse         → Business → User (owner)
WarehouseInventory → Warehouse → Business → User (owner)
ShopWarehouse     → Shop + Warehouse → Business → User (owner)

// --- Product chain ---
Product           → Business → User (owner)
Variant           → Product → Business → User (owner)
DamageReport      → Variant → Product → Business → User (owner)
ProductCategory   → Product + Category → Business → User (owner)

// --- Business-level ---
Business          → User (owner)
Category          → Business → User (owner)
DeliveryPartner   → Business → User (owner)
Shop              → Business → User (owner)

// --- Global (no Business chain) ---
Media             → User (owner)
```

---

## 2. Permission Model

### Type-Safe TypeScript Constant (`Permissions`)
While the database stores permissions as flexible `String` values to avoid migration overhead when adding new features, the application layer strictly defines permissions as a TypeScript `as const` object. This ensures 100% type-safety, refactoring support, and IDE autocompletion.

```typescript
export const Permissions = {
  // Global Wildcard
  ALL: '*',

  // --- Core Business Models ---
  BUSINESS_READ: 'business:read',
  BUSINESS_UPDATE: 'business:update',
  BUSINESS_ALL: 'business:*',
  
  SHOP_CREATE: 'shop:create',
  SHOP_READ: 'shop:read',
  SHOP_UPDATE: 'shop:update',
  SHOP_DELETE: 'shop:delete',
  SHOP_ALL: 'shop:*',

  WAREHOUSE_CREATE: 'warehouse:create',
  WAREHOUSE_READ: 'warehouse:read',
  WAREHOUSE_UPDATE: 'warehouse:update',
  WAREHOUSE_DELETE: 'warehouse:delete',
  WAREHOUSE_ALL: 'warehouse:*',

  // --- Product & Catalog ---
  PRODUCT_CREATE: 'product:create',
  PRODUCT_READ: 'product:read',
  PRODUCT_UPDATE: 'product:update',
  PRODUCT_DELETE: 'product:delete',
  PRODUCT_ALL: 'product:*',

  VARIANT_CREATE: 'variant:create',
  VARIANT_READ: 'variant:read',
  VARIANT_UPDATE: 'variant:update',
  VARIANT_DELETE: 'variant:delete',
  VARIANT_ALL: 'variant:*',

  CATEGORY_CREATE: 'category:create',
  CATEGORY_READ: 'category:read',
  CATEGORY_UPDATE: 'category:update',
  CATEGORY_DELETE: 'category:delete',
  CATEGORY_ALL: 'category:*',

  // --- Sales & Customers ---
  ORDER_CREATE: 'order:create',
  ORDER_READ: 'order:read',
  ORDER_UPDATE: 'order:update',
  ORDER_DELETE: 'order:delete',
  ORDER_ALL: 'order:*', // Covers OrderLineItem management

  CUSTOMER_CREATE: 'customer:create',
  CUSTOMER_READ: 'customer:read',
  CUSTOMER_UPDATE: 'customer:update',
  CUSTOMER_DELETE: 'customer:delete',
  CUSTOMER_ALL: 'customer:*',

  CUSTOMER_ADDRESS_CREATE: 'customer-address:create',
  CUSTOMER_ADDRESS_READ: 'customer-address:read',
  CUSTOMER_ADDRESS_UPDATE: 'customer-address:update',
  CUSTOMER_ADDRESS_DELETE: 'customer-address:delete',
  CUSTOMER_ADDRESS_ALL: 'customer-address:*',

  // --- Delivery & Logistics ---
  DELIVERY_PARTNER_CREATE: 'delivery-partner:create',
  DELIVERY_PARTNER_READ: 'delivery-partner:read',
  DELIVERY_PARTNER_UPDATE: 'delivery-partner:update',
  DELIVERY_PARTNER_DELETE: 'delivery-partner:delete',
  DELIVERY_PARTNER_ALL: 'delivery-partner:*', // Covers ShopDeliveryPartner assignment

  COURIER_STATE_CREATE: 'courier-state:create',
  COURIER_STATE_READ: 'courier-state:read',
  COURIER_STATE_UPDATE: 'courier-state:update',
  COURIER_STATE_DELETE: 'courier-state:delete',
  COURIER_STATE_ALL: 'courier-state:*',

  // --- Inventory & Warehousing ---
  WAREHOUSE_INVENTORY_CREATE: 'warehouse-inventory:create',
  WAREHOUSE_INVENTORY_READ: 'warehouse-inventory:read',
  WAREHOUSE_INVENTORY_UPDATE: 'warehouse-inventory:update',
  WAREHOUSE_INVENTORY_DELETE: 'warehouse-inventory:delete',
  WAREHOUSE_INVENTORY_ALL: 'warehouse-inventory:*',

  DAMAGE_REPORT_CREATE: 'damage-report:create',
  DAMAGE_REPORT_READ: 'damage-report:read',
  DAMAGE_REPORT_UPDATE: 'damage-report:update',
  DAMAGE_REPORT_DELETE: 'damage-report:delete',
  DAMAGE_REPORT_ALL: 'damage-report:*',

  // --- Operations & System ---
  MEDIA_CREATE: 'media:create',
  MEDIA_READ: 'media:read',
  MEDIA_UPDATE: 'media:update',
  MEDIA_DELETE: 'media:delete',
  MEDIA_ALL: 'media:*',

  REPORT_READ: 'report:read',
  REPORT_DELETE: 'report:delete',

  // --- Marketing & Promotions ---
  DISCOUNT_CREATE: 'discount:create',
  DISCOUNT_READ: 'discount:read',
  DISCOUNT_UPDATE: 'discount:update',
  DISCOUNT_DELETE: 'discount:delete',
  DISCOUNT_ALL: 'discount:*',

  // --- Settings & Customization ---
  SETTING_READ: 'setting:read',
  SETTING_UPDATE: 'setting:update',
  SETTING_ALL: 'setting:*',

  // --- User & Role Management ---
  USER_READ: 'user:read', // Global users, scoped in business context
  USER_UPDATE: 'user:update',
  
  ROLE_CREATE: 'role:create', // Manage custom business roles
  ROLE_READ: 'role:read',
  ROLE_UPDATE: 'role:update',
  ROLE_DELETE: 'role:delete',
  ROLE_ALL: 'role:*',
};
```

---

## 3. Role Definitions (Comprehensive)

### 3.1 System Defaults vs Dynamic Roles

**System Seeding Strategy:**
When a new `Business` is created, the system should automatically insert the default roles (e.g., "Business Manager", "Shop Manager") directly into the `Role` table with `businessId = newBusiness.id`, along with their default `RolePermission`s. 

**Dynamic Capabilities:**
Because every role is inherently scoped to a specific Business, the Business Admin can freely edit the permissions of these seeded roles, or create entirely new custom roles (e.g., "Refund Specialist") without affecting any other Business on the platform.

### 3.2 Standard Default Roles

These are the standard roles seeded by the system. Each Business defines its own permission set per role independently.

#### Platform-Level Roles (Global)

| Role | Count | Description | Default Permissions | Created By |
|------|-------|-------------|---------------------|------------|
| **Platform Super User** | **1** (singleton) | Full platform access. Can create/delete Platform Admins. | `*` | Seeded at app startup |
| **Platform Admin** | **Multiple** | Full platform access. Cannot manage Platform Super User. | `*` | Platform Super User only |

> **Note:** Both roles have identical permissions (`*`). The **only** difference is management authority:
> Platform Super User can create/delete Platform Admins. Platform Admin **cannot** touch Platform Super User.

#### Business-Level Roles (apply across the entire Facebook Page / Business)

Any user can create a Business. The creator automatically becomes the **Business Super Admin** of that Business. A single user can own multiple Businesses.

| Role | Description | Default Permissions | How Assigned |
|------|-------------|---------------------|---------------|
| **Business Super Admin** | Full access to everything in the Business. The Business creator gets this automatically. | `*` | Auto-assigned on Business creation (`Business.ownerId`) |
| **Business Manager (Page Admin)** | Full control over the online business operations. Can manage roles and settings. | `product:*`, `order:*`, `customer:*`, `warehouse-inventory:*`, `report:read`, `delivery-partner:*`, `damage-report:*`, `role:*`, `shop:*`, `warehouse:*` | Assigned by Business Super Admin |
| **Business Moderator (Page Moderator)** | Day-to-day operations. Can manage products, orders, and customers but cannot manage roles, shops, or warehouses. | `product:*`, `order:*`, `customer:*`, `customer-address:*`, `warehouse-inventory:read`, `report:read`, `delivery-partner:read`, `courier-state:read`, `courier-state:update` | Assigned by Business Super Admin |
| **Customer Support** | Replies to messages, creates and tracks orders for the page. | `order:create`, `order:read`, `order:update`, `customer:create`, `customer:read`, `product:read` | Assigned by Business Super Admin |
| **Order Dispatcher** | Prepares parcels, updates delivery statuses, books couriers. | `order:read`, `order:update`, `delivery-partner:read` | Assigned by Business Super Admin |

#### Shop-Level Roles (scoped to a specific Physical/Retail Outlet, if applicable)

| Role | Description | Default Permissions |
|------|-------------|---------------------|
| **Shop Manager** | Full control over one specific retail outlet. | `order:*`, `customer:*`, `product:read`, `delivery-partner:read`, `report:read` |

#### Warehouse-Level Roles (scoped to a specific Warehouse / Inventory Location)

| Role | Description | Default Permissions |
|------|-------------|---------------------|
| **Warehouse Manager** | Full control over one Warehouse. | `warehouse-inventory:*`, `damage-report:*`, `product:read`, `order:read` |


---

## 4. Prisma Schema (Permission System — 4 Tables)

```prisma
enum RoleType {
  PLATFORM_SUPER_USER
  PLATFORM_ADMIN
  BUSINESS_SUPER_ADMIN
  BUSINESS_DEFAULT
  BUSINESS_CUSTOM
}

enum ScopeType {
  PLATFORM
  BUSINESS
  SHOP
  WAREHOUSE
}

// ─────────────────────────────────────────────────
// TABLE 1: Role — belongs to one Business (or Platform)
// ─────────────────────────────────────────────────
model Role {
  id          BigInt   @id    // Snowflake ID
  businessId  BigInt?        // null = Platform-level role (e.g., Platform Admin)
  name        String         // e.g., "Business Manager", "Platform Admin"
  description String?
  roleType    RoleType       // Type-safe role identification
  isSystem    Boolean  @default(false) // true = seeded by system, can't be deleted

  createdAt DateTime @default(now())
  updatedAt DateTime @updatedAt

  business    Business?              @relation(fields: [businessId], references: [id], onDelete: Cascade)
  permissions RolePermission[]
  assignments UserRoleAssignment[]

  @@unique([businessId, name]) // "Manager" in Business A ≠ "Manager" in Business B
  @@map("roles")
}

// ─────────────────────────────────────────────────
// TABLE 2: RolePermission — what a Role can do
// ─────────────────────────────────────────────────
model RolePermission {
  id         BigInt @id    // Snowflake ID
  roleId     BigInt
  permission String        // "order:create", "order:refund", "*" — fully dynamic

  role Role @relation(fields: [roleId], references: [id], onDelete: Cascade)

  @@unique([roleId, permission])
  @@map("role_permissions")
}

// ─────────────────────────────────────────────────
// TABLE 3: UserRoleAssignment — who has what role, where
// ─────────────────────────────────────────────────
// scopeType values: ScopeType.PLATFORM | ScopeType.BUSINESS | ScopeType.SHOP | ScopeType.WAREHOUSE
//   PLATFORM  → scopeId = 0 (global access, for Platform Admin)
//   BUSINESS  → scopeId = business.id
//   SHOP      → scopeId = shop.id
//   WAREHOUSE → scopeId = warehouse.id
model UserRoleAssignment {
  id        BigInt @id    // Snowflake ID
  userId    BigInt
  roleId    BigInt
  scopeType ScopeType     // Type-safe scope
  scopeId   BigInt        // 0 for PLATFORM, otherwise entity ID

  createdAt DateTime @default(now())
  updatedAt DateTime @updatedAt

  user      User                          @relation(fields: [userId], references: [id], onDelete: Cascade)
  role      Role                          @relation(fields: [roleId], references: [id], onDelete: Cascade)
  overrides AssignmentPermissionOverride[]

  @@unique([userId, scopeType, scopeId]) // One role per user per scope
  @@map("user_role_assignments")
}

// ─────────────────────────────────────────────────
// TABLE 4: AssignmentPermissionOverride — per-scope exceptions
// ─────────────────────────────────────────────────
// Solves: "Same role, different Shop = different permissions" (Req 7)
// Solves: "Explicit DENY always overrides ALLOW" (Req 16)
//
// Example:
//   Rahim is "Cashier" in Dhaka Outlet    → override: ALLOW "order:refund"
//   Rahim is "Cashier" in Chittagong      → no override → no refund
model AssignmentPermissionOverride {
  id           BigInt @id    // Snowflake ID
  assignmentId BigInt        // FK → UserRoleAssignment
  permission   String        // e.g., "order:refund"
  effect       String        // "ALLOW" or "DENY"

  assignment UserRoleAssignment @relation(fields: [assignmentId], references: [id], onDelete: Cascade)

  @@unique([assignmentId, permission])
  @@map("assignment_permission_overrides")
}
```

### How Platform & Business Roles are stored

```
Platform Super User (singleton — seeded at app startup):
  Role               → { businessId: null, name: "Platform Super User", roleType: PLATFORM_SUPER_USER, isSystem: true }
  RolePermission     → { permission: "*" }
  UserRoleAssignment → { scopeType: "PLATFORM", scopeId: 0 }
  RULE: Only 1 user can ever hold this role. Enforced in application code.

Platform Admin (multiple — created by Platform Super User):
  Role               → { businessId: null, name: "Platform Admin", roleType: PLATFORM_ADMIN, isSystem: true }
  RolePermission     → { permission: "*" }
  UserRoleAssignment → { scopeType: "PLATFORM", scopeId: 0 }
  RULE: Only Platform Super User can assign/remove this role.

Business Owner (auto-seeded when any user creates a Business):
  Business           → { ownerId: userId }  ← tracks who created/owns it
  Role               → { businessId: X, name: "Business Super Admin", roleType: BUSINESS_SUPER_ADMIN, isSystem: true }
  RolePermission     → { permission: "*" }
  UserRoleAssignment → { userId: ownerId, scopeType: "BUSINESS", scopeId: X }
  RULE: Owner's Business Super Admin assignment cannot be removed.

User owns multiple Businesses (example):
  Business A (id=1) → { ownerId: 100 }  → User 100 is Business Super Admin of Business A
  Business B (id=2) → { ownerId: 100 }  → User 100 is also Business Super Admin of Business B
  Business C (id=3) → { ownerId: 200 }  → User 200 owns Business C (different user)
```

---

## 5. Key Invariants (Never Violate)

| # | Invariant |
|---|-----------|
| 1 | **Platform Super User is a singleton** — only 1 user can ever hold this role (enforced in UseCase) |
| 2 | Only **Platform Super User** can create/delete Platform Admins |
| 3 | **Platform Admin cannot** create/delete/modify Platform Super User |
| 4 | Platform Super User and Platform Admin have **identical permissions** (`*`) — difference is management authority only |
| 5 | **Any user** can create a Business → automatically becomes its Business Super Admin |
| 6 | A user can **own multiple Businesses** — Business Super Admin of each via `Business.ownerId` |
| 7 | Only the **Business Super Admin** can assign or modify roles inside their Business |
| 8 | `Role.isSystem = true` roles **cannot be deleted** — only their permissions can be edited |
| 9 | Roles are **Business-scoped** — `@@unique([businessId, name])` |
| 10 | Permissions are **string-based** — `"resource:action"` format, fully dynamic |
| 11 | A user can have **only one role per scope** — `@@unique([userId, scopeType, scopeId])` |
| 12 | `DENY` override **always wins** over role permission or `ALLOW` override |
| 13 | Business Owner's Business Super Admin assignment **cannot be removed** (enforced in code) |
| 14 | Scope `scopeId` must logically belong to the correct Business |
| 15 | Removing a user from a Business must cascade-delete all their assignments in that Business |

---

## 6. All Access Scenarios Covered

| # | Scenario | Mechanism |
|---|----------|-----------|
| ① | Platform Super User — singleton god-mode | `UserRoleAssignment` with `scopeType: "PLATFORM"`, role `"Platform Super User"`, `permission: "*"`. Only 1 ever. |
| ② | Platform Admin — global access (multiple) | `UserRoleAssignment` with `scopeType: "PLATFORM"`, role `"Platform Admin"`, `permission: "*"`. Created by Super User only. |
| ③ | User creates Business → auto Business Super Admin | `Business.ownerId = userId`. System seeds `Business Super Admin` role + assignment automatically. |
| ④ | Same user owns multiple Businesses | Multiple `Business` rows with same `ownerId`. Separate `UserRoleAssignment` per Business. |
| ⑤ | Same user, different Business, different role | Different `UserRoleAssignment` rows per Business |
| ⑥ | Same user, same Business, different Shop, different role | Different `UserRoleAssignment` rows with `scopeType: "SHOP"` |
| ⑦ | Same role, different Shop, different permissions | `AssignmentPermissionOverride` adds/removes specific permissions per scope |
| ⑧ | Explicit DENY | `AssignmentPermissionOverride` with `effect: "DENY"` — always wins |
| ⑨ | Same role name, different Business, different permissions | `Role` is `@@unique([businessId, name])` — fully isolated |
| ⑩ | Shop role grants linked Warehouse access | Resolver checks `ShopWarehouse` join table for linked shops |
| ⑪ | Business role aggregates child data | Resolver falls back from Shop/Warehouse → Business scope |

---
name: qr_code_guide
description: QR code generation, encoding, entity types, scanning for NestJS backend
---

# QR Code System - Complete Guide


## Quick Reference

### Entity Type Codes

> **Enum Location**: `src/common/enums/qr-entity-type.enum.ts`
> **Rule**: Always use the `QrEntityType` enum in your TypeScript code (e.g., `QrEntityType.ORDER`) instead of raw strings (`'ORD'`).

**Example:**
```typescript
// ❌ Bad
encodeQrData('ORD', 123);

// ✅ Good
import { QrEntityType } from 'src/common/enums/qr-entity-type.enum';

encodeQrData(QrEntityType.ORDER, 123);
```
**Enum Definition:**
```typescript
export enum QrEntityType {
  // Core E-Commerce
  ORDER = 'ORD',
  ORDER_LINE_ITEM = 'OLI',
  CUSTOMER = 'CUS',
  PRODUCT = 'PRD',
  VARIANT = 'VAR',
  SHOP = 'SHP',
  CATEGORY = 'CAT',
  INVOICE = 'INV',
  PAYMENT = 'PAY',
  RETURN = 'RTN',
  COUPON = 'CPN',

  // Multi-Tenant / Business
  BUSINESS = 'BIZ',
  ORGANIZATION = 'ORG',
  BRANCH = 'BRN',
  SUBSCRIPTION = 'SUB',
  USER = 'USR',

  // Warehouse Management
  WAREHOUSE = 'WH',
  ZONE = 'ZON',
  BIN_LOCATION = 'BIN',
  STOCK_ITEM = 'STK',
  SUPPLIER = 'SUP',
  PURCHASE_ORDER = 'PO',
  STOCK_TRANSFER = 'TRF',
  PICK_LIST = 'PCK',
  PACKING_SLIP = 'PKG',

  // Fulfilment & Delivery
  SHIPMENT = 'SHM',
  DELIVERY_PARTNER = 'DP',
  ROUTE = 'RTE',

  // Events & Ticketing
  EVENT = 'EVT',
  TICKET = 'TKT',
  BOOKING = 'BKG',

  // Loyalty & Rewards
  REWARD = 'RWD',
  GIFT_CARD = 'GFT',
}
```

#### 🛒 Core E-Commerce

| Code  | Entity           | Description                                | Example QR Data | Endpoint              | Use Case                                        |
| ----- | ---------------- | ------------------------------------------ | --------------- | --------------------- | ----------------------------------------------- |
| `ORD` | Order            | A placed customer order                    | `ORD:123`       | `/qr-code/ORD/123`    | Scan at pickup / dispatch to view order details |
| `OLI` | Order Line Item  | A single product line within an order      | `OLI:456`       | `/qr-code/OLI/456`    | Item-level scanning for fulfilment / packing    |
| `CUS` | Customer         | Registered customer profile                | `CUS:789`       | `/qr-code/CUS/789`    | Customer identity card / loyalty card           |
| `PRD` | Product          | A product listed in a shop                 | `PRD:101`       | `/qr-code/PRD/101`    | Product label / shelf tag                       |
| `VAR` | Variant          | A specific SKU variant of a product        | `VAR:202`       | `/qr-code/VAR/202`    | Variant-level barcode for stock management      |
| `SHP` | Shop             | A merchant shop                            | `SHP:303`       | `/qr-code/SHP/303`    | Shop entrance / marketing material              |
| `CAT` | Category         | A product category                         | `CAT:606`       | `/qr-code/CAT/606`    | Category shelf / display signage                |
| `INV` | Invoice          | A payment invoice for an order             | `INV:901`       | `/qr-code/INV/901`    | Printed invoice / receipt scan                  |
| `PAY` | Payment          | A payment transaction record               | `PAY:902`       | `/qr-code/PAY/902`    | Payment confirmation / reconciliation           |
| `RTN` | Return           | A return / refund request                  | `RTN:903`       | `/qr-code/RTN/903`    | Returns counter scan / refund verification      |
| `CPN` | Coupon           | A discount coupon or promo code            | `CPN:904`       | `/qr-code/CPN/904`    | Coupon redemption at checkout                   |

#### 🏢 Multi-Tenant / Business

| Code  | Entity           | Description                                | Example QR Data | Endpoint              | Use Case                                        |
| ----- | ---------------- | ------------------------------------------ | --------------- | --------------------- | ----------------------------------------------- |
| `BIZ` | Business         | A registered merchant business             | `BIZ:707`       | `/qr-code/BIZ/707`    | Business profile card / onboarding              |
| `ORG` | Organization     | Top-level tenant / organization            | `ORG:001`       | `/qr-code/ORG/001`    | Tenant identity / SaaS onboarding               |
| `BRN` | Branch           | A physical branch of a business            | `BRN:002`       | `/qr-code/BRN/002`    | Branch entrance / staff check-in                |
| `SUB` | Subscription     | A tenant's active subscription plan        | `SUB:003`       | `/qr-code/SUB/003`    | Plan verification / renewal reminder            |
| `USR` | User             | A platform user account (admin / merchant) | `USR:808`       | `/qr-code/USR/808`    | Staff badge / admin identity verification       |

#### 🏭 Warehouse Management

| Code  | Entity           | Description                                | Example QR Data | Endpoint              | Use Case                                        |
| ----- | ---------------- | ------------------------------------------ | --------------- | --------------------- | ----------------------------------------------- |
| `WH`  | Warehouse        | A physical storage location                | `WH:404`        | `/qr-code/WH/404`     | Warehouse entry gate / location tag             |
| `ZON` | Zone             | A named zone within a warehouse            | `ZON:101`       | `/qr-code/ZON/101`    | Zone signage / picking navigation               |
| `BIN` | Bin Location     | A specific bin/slot within a zone          | `BIN:102`       | `/qr-code/BIN/102`    | Bin label for put-away / pick confirmation      |
| `STK` | Stock Item       | A unit of stock for a variant in a bin     | `STK:103`       | `/qr-code/STK/103`    | Stock audit / inventory count                   |
| `SUP` | Supplier         | A goods supplier / vendor                  | `SUP:104`       | `/qr-code/SUP/104`    | Supplier badge / inbound goods verification     |
| `PO`  | Purchase Order   | An order placed with a supplier            | `PO:105`        | `/qr-code/PO/105`     | Goods receipt / inbound shipment matching       |
| `TRF` | Stock Transfer   | A transfer of stock between warehouses     | `TRF:106`       | `/qr-code/TRF/106`    | Inter-warehouse movement tracking               |
| `PCK` | Pick List        | A list of items to be picked from stock    | `PCK:107`       | `/qr-code/PCK/107`    | Picker assignment / pick confirmation           |
| `PKG` | Packing Slip     | A packing slip attached to a shipment      | `PKG:108`       | `/qr-code/PKG/108`    | Packing station / dispatch verification         |

#### 🚚 Fulfilment & Delivery

| Code  | Entity           | Description                                | Example QR Data | Endpoint              | Use Case                                        |
| ----- | ---------------- | ------------------------------------------ | --------------- | --------------------- | ----------------------------------------------- |
| `SHM` | Shipment         | An outbound shipment for an order          | `SHM:201`       | `/qr-code/SHM/201`    | Shipment label / last-mile tracking             |
| `DP`  | Delivery Partner | A registered delivery partner agent        | `DP:505`        | `/qr-code/DP/505`     | Rider identity badge / dispatch verification    |
| `RTE` | Route            | A delivery route assigned to a rider       | `RTE:202`       | `/qr-code/RTE/202`    | Route sheet scan / dispatch sequencing          |

#### 🎟️ Events & Ticketing

| Code  | Entity           | Description                                | Example QR Data | Endpoint              | Use Case                                        |
| ----- | ---------------- | ------------------------------------------ | --------------- | --------------------- | ----------------------------------------------- |
| `EVT` | Event            | A scheduled event or exhibition            | `EVT:301`       | `/qr-code/EVT/301`    | Event poster / promotion scanning               |
| `TKT` | Ticket           | An issued ticket for an event              | `TKT:302`       | `/qr-code/TKT/302`    | Gate entry / ticket validation                  |
| `BKG` | Booking          | A reserved booking or appointment          | `BKG:303`       | `/qr-code/BKG/303`    | Check-in at reception / reservation lookup      |

#### 💳 Loyalty & Rewards

| Code  | Entity           | Description                                | Example QR Data | Endpoint              | Use Case                                        |
| ----- | ---------------- | ------------------------------------------ | --------------- | --------------------- | ----------------------------------------------- |
| `RWD` | Reward           | A redeemable loyalty reward                | `RWD:801`       | `/qr-code/RWD/801`    | In-store reward redemption                      |
| `GFT` | Gift Card        | A prepaid gift card                        | `GFT:802`       | `/qr-code/GFT/802`    | Gift card scanning at checkout                  |

### API Endpoints

**Unified Endpoint (Recommended)**:

```
GET /qr-code/:entityType/:entityId
Content-Type: image/png
```

---

## Encoding Scheme

### Format Structure

All QR codes follow a standardized encoding format:

```
{ENTITY_TYPE}:{ENTITY_ID}
```

### Examples

```
ORD:1          → Order ID 1
OLI:25         → Order Line Item ID 25
CUS:100        → Customer ID 100
PRD:50         → Product ID 50
VAR:75         → Variant ID 75
SHP:5          → Shop ID 5
CAT:10         → Category ID 10
INV:101        → Invoice ID 101
PAY:202        → Payment ID 202
RTN:303        → Return ID 303
CPN:404        → Coupon ID 404

BIZ:10         → Business ID 10
ORG:1          → Organization ID 1
BRN:5          → Branch ID 5
SUB:20         → Subscription ID 20
USR:500        → User ID 500

WH:3           → Warehouse ID 3
ZON:1          → Zone ID 1
BIN:105        → Bin Location ID 105
STK:500        → Stock Item ID 500
SUP:45         → Supplier ID 45
PO:10          → Purchase Order ID 10
TRF:5          → Stock Transfer ID 5
PCK:12         → Pick List ID 12
PKG:15         → Packing Slip ID 15

SHM:100        → Shipment ID 100
DP:2           → Delivery Partner ID 2
RTE:1          → Route ID 1
```


### Utility Functions
**Location**: `src/common/utils/qr.util.ts`

```typescript
// ── Encoding ──────────────────────────────────────────────
encodeQrData(entityType: string, entityId: string | number | bigint): string
// Safely formats entity data into the standard '{TYPE}:{ID}' pattern.
// Throws InvalidQrDataError (DomainError, 400) if inputs are missing.
// encodeQrData('ORD', '123') → "ORD:123"

// ── Generation ──────────────────────────────────────────────
generateQrBuffer(qrData: string): Promise<Buffer>
// Takes the encoded string and generates the actual PNG image buffer.
// Wraps the underlying 'qrcode' library logic. Used directly by the controller.
// generateQrBuffer('ORD:123') → <Buffer 89 50 4e 47 ...>

// ── Decoding ────────────────────────────────────────────────
decodeQrData(qrData: string): { entityType: string; entityId: string }
// Decodes a scanned QR string back into its constituent parts.
// Throws InvalidQrDataError (DomainError, 400) if the format is invalid.
// decodeQrData('ORD:123') → { entityType: 'ORD', entityId: '123' }

// ── Validation ──────────────────────────────────────────────
isValidQrEntityType(entityType: string): boolean
// Checks if the parsed type code exists in the system's allowed list
// (e.g., ORD, CUS, PRD, SHP, WH, etc.)
// isValidQrEntityType('ORD') → true
// isValidQrEntityType('XYZ') → false
```

### Encoding & Decoding Algorithm Theory

The system uses a highly efficient, string-based deterministic algorithm. It purposefully avoids cryptographic hashing or Base64 encoding for the QR payload to keep the data density minimal and parsing speed instantaneous.

**1. Encode Formula (Backend)**
```typescript
export function encodeQrData(entityType: string, entityId: string | number | bigint): string {
  if (!entityType || !entityId) {
    throw new InvalidQrDataError('Entity type and ID are required.');
  }
  // Formula: Concatenate with a strict colon delimiter
  return `${entityType.toUpperCase()}:${entityId.toString()}`;
}
```

**2. Decode Technique (Backend)**
The `decodeQrData` utility implements a fail-fast string splitting technique:
```typescript
export function decodeQrData(qrData: string): { entityType: string; entityId: string } {
  // Step A: Type Check
  if (!qrData || typeof qrData !== 'string') throw new InvalidQrDataError('String required');

  // Step B: The Decode Technique — Split by the known delimiter (":")
  const parts = qrData.split(':');
  
  // Step C: Structural Validation (Strict Length)
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new InvalidQrDataError('Must strictly match format ENTITY_TYPE:ENTITY_ID');
  }

  const [entityType, entityId] = parts;

  // Step D: Type Validation
  if (!isValidQrEntityType(entityType)) {
    throw new InvalidQrDataError('Unknown QR entity type');
  }

  // Step E: Return Decoded Payload
  return { entityType, entityId };
}
```

### Data Storage Strategy

**Architectural Rule:** Real-time Generation (No DB Storage)

It is **NOT necessary** (and considered an anti-pattern) to store the generated QR code buffer, base64 string, or image file in the database. 

QR Codes should **always be generated in real-time** when requested by the client (e.g., via the `GET /qr-code/:entityType/:entityId` endpoint).

**Why Real-time Generation?**
1. **Always Up-To-Date:** Ensures that if the underlying entity identifier changes, the QR code reflects it immediately without needing synchronization.
2. **Zero Storage Cost:** Saves significant database/S3 space. A typical database just stores the `id`, and the QR code is generated mathematically on the fly.
3. **Format Flexibility:** Clients can request the QR code in different sizes, colors, or error correction levels dynamically without the backend having to pre-generate and store multiple versions.

**Encoded Data Format (Minimal Payload):**
- Format: `{ENTITY_TYPE}:{ENTITY_ID}` (e.g., `ORD:123`)
- Benefits: Extremely small payload results in a simpler, faster-scanning QR code pattern. 

*Note: Avoid embedding large JSON objects into the QR code unless the system specifically requires offline, disconnected scanning capabilities, as it creates dense, hard-to-read codes.*

---

## API Endpoints

### Unified QR Code Endpoint

```
GET /qr-code/:entityType/:entityId
```

**Parameters:**

- `entityType`: Entity type code (ORD, OLI, CUS, PRD, VAR, SHP, WH, DP, CAT)
- `entityId`: Snowflake ID of the entity (decimal string, validated by `ParseSnowflakeIdPipe`)

**Response:**

- Content-Type: `image/png`
- Returns: PNG image buffer of QR code
- `Cache-Control: private, max-age=86400` (the image is deterministic for a given payload)

**Access:** the endpoint requires authentication and the same ownership/tenant check as reading the entity itself — a QR image reveals the entity id.

**Examples:**

```
GET /qr-code/ORD/1          → QR code for Order ID 1
GET /qr-code/OLI/25         → QR code for Order Line Item ID 25
GET /qr-code/CUS/100        → QR code for Customer ID 100
GET /qr-code/PRD/50         → QR code for Product ID 50
GET /qr-code/VAR/75         → QR code for Variant ID 75
```

---

## QR Code Scanning Flow

```
1. Scan QR Code → Get encoded string (e.g., "ORD:123")
2. Decode Entity Type → Extract "ORD" (Order)
3. Decode Entity ID → Extract "123"
4. Validate → Check entity type and ID format
5. Authenticate → Verify user permissions
6. Fetch Data → Call appropriate API endpoint
7. Authorize → Check user has access to entity
8. Display/Process → Show entity details or perform action
```

---

## Implementation Guidelines

### 🔴 Must Have (Critical Foundation)
These are non-negotiable for a secure, functioning QR system:

1. **Real-Time Generation Endpoint**: A unified `GET /qr-code/:type/:id` that returns a Buffer (`image/png`), completely avoiding saving QR images to the database. Authenticated, authorized and throttled like any other read.
2. **Centralized Enum Validation**: The `QrEntityType` enum we just created strictly validates all incoming requests.
3. **Pure Utility Functions**: The `encodeQrData` and `decodeQrData` methods must exist to isolate string manipulation from business logic.
4. **Strict Payload Format**: Enforcing the exact `{TYPE}:{ID}` format universally to prevent arbitrary strings from breaking the scanner logic.
5. **Signed payload for value-bearing types**: Any QR that grants value or access on its own — gift cards (`GFT`), tickets, vouchers, invoices/payment links, returns — **must** carry an HMAC: `{TYPE}:{ID}:{SIG}` where `SIG = base64url(HMAC-SHA256(secret, "{TYPE}:{ID}"))` truncated to ≥ 16 chars, verified with a constant-time compare (`crypto.timingSafeEqual`). The secret comes from env via `getOrThrow`. Sequential or Snowflake ids alone are guessable/enumerable.
6. **Scans never skip authorization**: decoding a QR only identifies the entity; the scan endpoint still authenticates the user and checks access before returning data or performing an action.

### 🟡 Advanced Features
1. **DTO Decorator (`@IsQrData`)**: A custom `class-validator` decorator. When a mobile app scans a QR and sends the string in a POST request, the decorator automatically runs `decodeQrData` and rejects malformed scans before they hit your controller.
2. **Dynamic Styling (Query Params)**: Allowing the frontend to pass `?size=500&color=FF0000` for print/marketing versions. Validate with a DTO: `size` integer **128–1024** (clamped), `color` `^[0-9A-Fa-f]{6}$`, error-correction level enum — unbounded sizes let one request burn CPU and memory.
3. **Signed QR Codes for every type (optional hardening)**: Extend the mandatory HMAC (Must Have #5) to all entity types when QR codes are printed publicly, so forged or guessed codes are rejected before any database lookup.


---
name: nestjs-qr-code
description: QR codes in this backend - PREFIX:TOKEN payloads with stored nanoid qrToken, QrPrefix/QrCodeEntityType enums, qr-code.util helpers, QrCodeService (PNG/data URL, enrich responses), GET /qr-code endpoint, scan/resolve flow, security. Use when adding QR support to an entity, generating, or scanning QR codes.
---

# QR Codes

## Payload
- Format **`PREFIX:TOKEN`** (e.g. `PRD:k3j9x0q2m7a1b5c8`). Prefix = entity type code; token = 16-char nanoid `[0-9a-z]`, random and **unique per entity** → not guessable, unlike `PRD:123`.
- Never embed JSON/PII; keep payloads tiny (faster, lower-density codes).
- Prefix codes: `common/enums/qr-prefix.enum.ts` → `QrPrefix` (PRD, VAR, ORD, CUS, DP, SHP, WH). Full list incl. OLI, CAT, INV, PAY, RTN, CPN, BIZ, ORG, BRN, SUB, USR, ZON, BIN, STK, SUP, PO, TRF, PCK, PKG, SHM, RTE, EVT, TKT, BKG, RWD, GFT: `QrCodeEntityType` in `common/qrcode/qr-code-service.port.ts`. Always use the enum, never string literals; add new codes there.

## Storage (per QR-enabled model)
```prisma
qrToken  String? @unique @map("qr_token")
qrPrefix String  @default("PRD") @map("qr_prefix")
```
Store only prefix + token — **never images/base64**; images are rendered on request. Generate the token in the create use case (`generateQrTokenId()`), like the Snowflake ID. Regenerate (revoke) by issuing a new token.

## Utilities (`common/utils/qr-code.util.ts`)
`generateQrTokenId()` · `generateQrPayload(prefix, token?)` · `buildQrValue(prefix?, token?)` (undefined if either missing) · `parseQrPayload(payload) → {prefix, token} | null` · `QrInfo {prefix, token, value}`.

## Service (`common/qrcode/qrcode.service.ts`, port `QrCodeServicePort`)
`generateQrCodeBuffer(type, id)` (PNG) · `generateQrCodeDataUrl(type, id)` · `enrichWithQrCode(entity, type, id)` / `enrichManyWithQrCode(entities, type, getId)` → adds `qr: QrInfo` to response objects. Inject via its port token in application code.

## API
- `GET /qr-code/:entityType/:entityId` → `image/png` (`modules/common/qrcode/qrcode.controller.ts`). Validate `entityType` against the enum and the ID with `ParseSnowflakePipe`; authorize access to the entity before rendering; `Cache-Control: private, max-age=…`.
- Optional query `size` (clamp e.g. 128–1024), `margin`, error-correction level (`M` default, `H` if a logo overlays).
- Entity responses expose `qr: {prefix, token, value}`; clients render or call the image endpoint.

## Scan → resolve
1. Client sends scanned string → validate with `parseQrPayload` (+ a custom `@IsQrPayload()` DTO validator); invalid → 400 `QrDomainError`.
2. Map prefix → entity type; look up by `qrToken` (unique index) **within the caller's organization**.
3. Not found or other tenant → 404 (don't leak existence). Then apply normal permission checks and return/act.
4. Rate-limit scan endpoints; log scans for audit if they trigger actions (check-in, redeem).

## Security
Tokens are bearer-like for public flows (tickets, coupons, gift cards): make them single-use or stateful server-side (redeemed flag), and consider an HMAC suffix for offline verification. Never put sequential IDs in QR codes that grant access.

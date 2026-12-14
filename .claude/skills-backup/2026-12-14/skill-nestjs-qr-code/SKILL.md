---
name: nestjs-qr-code
description: QR codes - PREFIX:TOKEN payloads, stored qrToken/qrPrefix, utils, QrCodeService, /qr-code endpoint, scan resolution, security. Use when adding QR to an entity, rendering or scanning QR codes.
---

# QR Codes

> **If the files/utilities named here don't exist in the current repo:** treat this skill as the spec — create them exactly as described (same paths, names, signatures) instead of inventing alternatives; never import a path you haven't verified exists.

## Payload
`PREFIX:TOKEN`, e.g. `PRD:k3j9x0q2m7a1b5c8` — token = 16-char nanoid `[0-9a-z]`, unique per entity (unguessable). No JSON/PII/sequential IDs in payloads.
Prefixes: `QrPrefix` (`common/enums/qr-prefix.enum.ts`: PRD VAR ORD CUS DP SHP WH); full set `QrCodeEntityType` (`common/qrcode/qr-code-service.port.ts`, also OLI CAT INV PAY RTN CPN BIZ ORG BRN SUB USR ZON BIN STK SUP PO TRF PCK PKG SHM RTE EVT TKT BKG RWD GFT). Use enums, never literals.

## Add QR to an entity
1. Prisma: `qrToken String? @unique @map("qr_token")`, `qrPrefix String @default("<CODE>") @map("qr_prefix")`.
2. Create use case: `qrToken = generateQrTokenId()` (like the Snowflake id).
3. Response: `qr: {prefix, token, value}` via `enrichWithQrCode(entity, type, id)` / `enrichManyWithQrCode(...)`.
4. Revoke = issue a new token. Never store images/base64.

## Utils (`common/utils/qr-code.util.ts`)
`generateQrTokenId()` · `generateQrPayload(prefix, token?)` · `buildQrValue(prefix?, token?)` → undefined if missing · `parseQrPayload(s)` → `{prefix, token} | null` · type `QrInfo`.

## Service & endpoint
`QrCodeService` (`common/qrcode`, port `QrCodeServicePort`, inject via token): `generateQrCodeBuffer(type, id)` PNG · `generateQrCodeDataUrl(type, id)`.
`GET /qr-code/:entityType/:entityId` → `image/png`: validate enum + `ParseSnowflakePipe`, authorize access, clamp `size` 128–1024, ECC `M` (`H` with logo), `Cache-Control: private`.

## Scan → resolve
`parseQrPayload` (invalid → 400 `QrDomainError`) → prefix → entity type → find by `qrToken` **within caller's organization** → missing/other tenant → 404 → permission check → act. Rate-limit scan endpoints; audit action scans.

## Bearer QR (tickets, coupons, gift cards)
Single-use/stateful (redeemed flag); optional HMAC suffix for offline validation.

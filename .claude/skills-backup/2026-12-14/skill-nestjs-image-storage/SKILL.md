---
name: nestjs-image-storage
description: Platform image storage on Cloudflare R2 - StoragePort, R2 adapter, ImageStorageService processing, key format, env, security. Use for storage-layer work; upload APIs → nestjs-media.
---

# Image Storage (`src/platform/storage`)

> **If the files/utilities named here don't exist in the current repo:** treat this skill as the spec — create them exactly as described (same paths, names, signatures) instead of inventing alternatives; never import a path you haven't verified exists.

## Layout
`storage.module.ts` · `storage.di-tokens.ts` (`STORAGE_PORT`) · `storage-adapter.factory.ts` (→ R2) · `image/port/storage.port.ts` (`save get getUrl delete exists`) · `image/service/image-storage.service.ts` · `image/adapter/r2-storage.adapter.ts` (prod) · `vps-file-storage.adapter.ts` (local dev only) · `image/util/` (key, format, convert, metadata).
Flow: `MediaController → UploadMediaUseCase → MediaStoragePort adapter → ImageStorageService → StoragePort → R2`. Modules never touch R2/S3 SDK.

## Processing
size check → magic-byte format (`detectImageFormat`, allowlist JPEG/PNG/WebP/GIF) → Sharp: auto-rotate, strip metadata/EXIF, cap dimensions + pixel limit (decompression bombs), WebP q≈82 → read width/height → save. Corrupt/unsupported → 400/422.

## Keys
`yyyy/mm/dd/yyyy-mm-dd-<nanoid11>.webp` — zero-padded, lowercase, no leading/trailing `/`, never from client filename. `generateStorageKey()` / `isValidStorageKey()`. Postgres stores the key; reads go DB → key → port; never list the bucket.

## R2 adapter
```ts
new S3Client({region: 'auto', endpoint: `https://${accountId}.r2.cloudflarestorage.com`, credentials, forcePathStyle: true,
  requestHandler: new NodeHttpHandler({connectionTimeout: 5_000, requestTimeout: 30_000}), maxAttempts: 3, retryMode: 'adaptive'});
```
`save` PutObject + `Content-Type: image/webp` + `Cache-Control: public, max-age=31536000, immutable` · `getUrl` = `${R2_PUBLIC_URL}/${key}` · `delete` idempotent · `exists` HeadObject. Private assets → short-lived presigned GET.
Env (validated at construction): `R2_ACCOUNT_ID R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY R2_BUCKET R2_PUBLIC_URL`.

## Rules
Authenticated uploads · quotas + rate limits · keys immutable (new upload = new key) · delete object after the DB row is deleted/committed · orphan cleanup job · audit with requestId, no PII.

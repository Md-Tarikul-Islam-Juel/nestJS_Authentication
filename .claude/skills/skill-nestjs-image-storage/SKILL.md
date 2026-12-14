---
name: nestjs-image-storage
description: Platform image storage on Cloudflare R2 - StoragePort, R2StorageAdapter (@aws-sdk/client-s3), ImageStorageService (magic-byte detection, WebP via Sharp, EXIF strip), storage key format, env vars, security, two-phase upload. Use for storage-layer work; for upload APIs/media objects use nestjs-media.
---

# Image Storage (`src/platform/storage`)

## Layout
```
storage.module.ts · storage.di-tokens.ts (STORAGE_PORT) · storage-adapter.factory.ts (→ R2StorageAdapter)
image/port/storage.port.ts            save · get · getUrl · delete · exists
image/service/image-storage.service.ts  detect format → convert WebP → key → save
image/adapter/r2-storage.adapter.ts      production
image/adapter/vps-file-storage.adapter.ts local dev only — never wired in prod
image/util/ storage-key.util.ts · image-format.util.ts · image-convert.util.ts · image-metadata.util.ts
```
Flow: `MediaController → UploadMediaUseCase → MediaStorageAdapter (module port) → ImageStorageService → StoragePort → R2`. Modules never call R2 or the S3 SDK directly.

## Keys
- Format **`yyyy/mm/dd/yyyy-mm-dd-<nanoid11>.webp`** (zero-padded, lowercase, no leading/trailing `/`). `generateStorageKey()` / `isValidStorageKey()`.
- Never derived from the client filename (path traversal). Postgres stores the key (`media.storageKey`); reads go DB → key → `StoragePort`; never list the bucket.

## Processing (`ImageStorageService`)
Validate size → `detectImageFormat()` by magic bytes (JPEG/PNG/WebP/GIF allowlist, not extension/mimetype header) → Sharp: auto-rotate, strip EXIF/metadata, cap dimensions, convert WebP (q≈82) → extract width/height → save. Reject decompression bombs (pixel limit) and corrupt images with 400/422.

## R2 adapter
```ts
new S3Client({region: 'auto', endpoint: `https://${accountId}.r2.cloudflarestorage.com`,
  credentials: {accessKeyId, secretAccessKey}, forcePathStyle: true,
  requestHandler: new NodeHttpHandler({connectionTimeout: 5_000, requestTimeout: 30_000}),
  maxAttempts: 3, retryMode: 'adaptive'});
```
`save` = PutObject with `Content-Type: image/webp`, `Cache-Control: public, max-age=31536000, immutable` · `get` = GetObject → Buffer · `getUrl` = `${R2_PUBLIC_URL}/${key}` (no call) · `delete` = DeleteObject (idempotent) · `exists` = HeadObject. Private assets → presigned GET URLs with short expiry instead of public URL.

## Env (validated at construction, fail fast)
`R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY`, `R2_BUCKET`, `R2_PUBLIC_URL` — read via `ConfigService`, never hardcoded.

## Two-phase upload
1. `POST /v1/media` (multipart) → stored, returns `{mediaId, url}`.
2. Entity create/update sends only `mediaId`; the use case verifies the media belongs to the caller/org before linking. Orphaned uploads (never linked) are purged by a scheduled job.

## Rules
Authenticate uploads · per-user/org quotas and rate limits · delete object when the media row is deleted (after commit) · keys are immutable (new upload = new key, CDN-safe) · audit upload/delete with request id, no PII.

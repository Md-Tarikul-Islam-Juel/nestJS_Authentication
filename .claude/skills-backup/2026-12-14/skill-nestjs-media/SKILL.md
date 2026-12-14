---
name: nestjs-media
description: Media module - upload policy, single/bulk upload pipeline, type detection, quotas, MediaResponseDto, attaching media to other entities, access rules, errors. Use for uploads, media responses or linking media.
---

# Media (`src/modules/media`)

> **If the files/utilities named here don't exist in the current repo:** treat this skill as the spec — create them exactly as described (same paths, names, signatures) instead of inventing alternatives; never import a path you haven't verified exists.

## Pieces
- domain: `media.entity.ts` · `MediaKind` (IMAGE VIDEO AUDIO DOCUMENT ARCHIVE OTHER) · `MediaUploadPolicy` (pure constants) · VOs `MediaKindVO`, `FileSizeVO`, `StorageKeyVO` · errors `MediaNotFoundError` 404, `MediaAccessDeniedError` 403, `MediaQuotaExceededError` 409, `MediaStorageError` 500 · ports repository/storage/image-metadata/service.
- application: commands upload/get/list/delete · use cases upload, get-image, delete, list-paginated, quota, count · `MediaQuotaService` · `MediaMapper`.
- infrastructure: storage adapter → platform `ImageStorageService` (→ nestjs-image-storage) · Prisma repository.

## Policy (SSOT, no framework imports)
`maxFileSize` 5 MB · `maxBulkCount` 10 · `allowedMimeTypes` allowlist · `blockedExtensions` (.exe .sh .php .js .bat .cmd). Interface builds Multer `limits` + `ParseFilePipe` from it; never hardcode sizes.

## Upload pipeline
1. `FileInterceptor('file')` / `FilesInterceptor('files', MediaUploadPolicy.maxBulkCount)`, memory storage.
2. Controller: `UploadMediaCommand.fromFile(file, userId)` → service → `MediaMapper.toResponse(entity)`.
3. Use case: quota → kind by magic bytes (`MediaKindVO.detect`, never client mimetype) → optional malware scan (documents) → images to WebP → `StorageKeyVO` → store → DB row (Snowflake id, owner/org, kind, size, dims, sanitized `originalName`).
4. DB insert fails ⇒ delete stored object. Bulk: validate all before storing any; per-file results.

## Response — `MediaResponseDto` (all `@ApiProperty`), returned as `data.media`
```json
{"id":"1234567890123456789","url":"https://…/v1/media/1234567890123456789/image","fileName":"2025-05-16-a1b2c3d4.webp",
 "originalName":"photo.png","mimeType":"image/webp","size":48291,"type":"image","extension":"webp",
 "thumbnailUrl":"https://…/thumbnail","createdAt":"2025-05-16T10:00:00.000Z"}
```

## Linking from other modules
- Write: store `mediaId BigInt?` FK only; DTO `mediaId?: string | null`; use case checks existence + ownership/org before linking.
- Read: embed `media: MediaMapper.toResponse(row.media) | null`. No `imageUrl` string fields.
- Reuse via `MediaService` port from `MediaModule`; never reimplement upload.

## Access & errors
Auth on upload/list/delete · owner/org check on get/stream/delete · private media via authorized stream or presigned URL · no ID enumeration · rate-limit uploads · never log buffers/signed URLs · soft-delete row, remove object after commit. Validator failures 400/413/415; domain cases via `Media*Error`; never return partial objects.

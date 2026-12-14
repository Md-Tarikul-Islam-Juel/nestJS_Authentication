---
name: nestjs-media
description: Media module (src/modules/media) - upload policy, single/bulk multipart upload, magic-byte type detection (MediaKind), quotas, MediaResponseDto shape, mediaId-only writes and embedded media on reads, ownership, storage ports, errors. Use for uploads, media responses, or attaching media to other entities.
---

# Media Module

## Structure (`src/modules/media`)
```
domain/   entities/media.entity.ts · enums/media-kind.enum.ts (IMAGE, VIDEO, AUDIO, DOCUMENT, ARCHIVE, OTHER)
          policies/media-upload.policy.ts (pure constants) · value-objects/ (MediaKindVO, FileSizeVO, StorageKeyVO)
          errors/ MediaNotFoundError 404 · MediaAccessDeniedError 403 · MediaQuotaExceededError 409 · MediaStorageError 500
          ports/ media.repository.port · media-storage.port · image-metadata.port · media-service.port
application/ commands (upload/get/list/delete) · use-cases (upload, get-image, delete-by-id, list-paginated, quota, count)
             services/media-application.service.ts, media-quota.service.ts · mappers/media.mapper.ts
infrastructure/ storage adapter → platform ImageStorageService (see nestjs-image-storage) · prisma repository
interface/ controllers · dto · swagger · upload config built from the domain policy
```

## Upload policy (SSOT: `MediaUploadPolicy`, no framework imports)
`maxFileSize` 5 MB · `maxBulkCount` 10 · `allowedMimeTypes` allowlist (jpeg, png, webp, gif, pdf…) · `blockedExtensions` (.exe .sh .php .js .bat .cmd). Interface layer turns it into Multer `limits` + `ParseFilePipe` validators; never hardcode sizes in controllers.

## Upload pipeline
1. `@UseInterceptors(FileInterceptor('file'))` / `FilesInterceptor('files', MediaUploadPolicy.maxBulkCount)`, memory storage, size limit.
2. Controller: `UploadMediaCommand.fromFile(file, userId)` → service → `MediaMapper.toResponse(entity)`. No raw Multer objects past the controller.
3. Use case: quota check (`MediaQuotaService`) → detect kind by **magic bytes** (`file-type`/`MediaKindVO.detect`, never client `mimetype`) → optional malware scan port for documents → images normalized to WebP → `StorageKeyVO` key → storage port save → DB row (Snowflake id, userId/orgId, kind, size, dims, originalName sanitized for display only).
4. Storage write first, DB row second; if the DB insert fails, delete the stored object (compensation).
5. Bulk: validate all before storing any; report per-file results.

## Response (`MediaResponseDto`, every field `@ApiProperty`)
```json
{"id":"1234567890123456789","url":"https://…/v1/media/1234567890123456789/image","fileName":"2025-05-16-a1b2c3d4.webp",
 "originalName":"photo.png","mimeType":"image/webp","size":48291,"type":"image","extension":"webp",
 "thumbnailUrl":"https://…/thumbnail","createdAt":"2025-05-16T10:00:00.000Z"}
```
Wrapped by the global response interceptor as `data.media` (object for single, array for list). IDs are strings, dates ISO-8601.

## Integration with other modules
- **Write**: entities store only `mediaId` (FK `BigInt`, `onDelete: SetNull` or Restrict). DTO field `mediaId?: string | null`; the use case verifies the media exists and belongs to the caller/org before linking.
- **Read**: join and embed `media: MediaMapper.toResponse(row.media) | null`. Never add `imageUrl: string` columns/fields.
- Inject `MediaService` (via its port) from `MediaModule`; never reimplement upload elsewhere.

## Access & security
Authenticated upload/list/delete; ownership/org check on get/stream/delete (403/404); private media streamed through an authorized endpoint or short-lived signed URL; no enumeration by ID; rate-limit uploads; per-user/org quotas; path traversal impossible (server-generated keys); never log buffers or signed URLs; delete = soft-delete row, then storage object removed by job/after commit.

## Errors
Invalid type/size → 400/415/413 from validators; domain cases via the `Media*Error` classes above (bubble to the global filter). Never return partial media objects on failure.

---
name: nestjs-media
description: >-
  Specific trigger: Use when the user asks about media upload, media retrieval,
  media response formatting, media object structure, image/document/video/audio
  handling, thumbnails, previews, storage integration (local, S3, MinIO, CDN,
  Cloudinary, signed URLs), or attaching media to other modules.
disable-model-invocation: false
---

# Backend Media Workflow

<system_instructions>
CRITICAL MANDATORY INSTRUCTION: IMMEDIATELY upon triggering this skill, you MUST print the following banner wrapped in a terminal-style markdown code block at the absolute beginning of your response. DO NOT wait or output any other text first. If multiple skills are triggered, print each one sequentially in its own separate code block without delay:

```
==================================================
----------------------SKILL-----------------------
-----------------nestjs-media-------------------
==================================================
```
</system_instructions>

## Golden rule

**Never return media as a plain URL string.** Always return a structured `MediaResponseDto` object (or `null`).

```typescript
// ❌ Forbidden
media: 'https://example.com/uploads/file.png';
avatarUrl: 'https://cdn.example.com/u/1.jpg';

// ✅ Required
return MediaMapper.toResponse(mediaEntity);
```

## Key locations

| Area | Path |
|------|------|
| Media module | `src/modules/media/` |
| Domain enums (SSOT) | `src/modules/media/domain/enums/media-kind.enum.ts` |
| Domain policies | `src/modules/media/domain/policies/media-upload.policy.ts` |
| Domain value objects | `src/modules/media/domain/value-objects/` |
| Domain ports | `src/modules/media/domain/ports/` |
| Media mapper | `src/modules/media/application/mappers/media.mapper.ts` |
| Upload command | `src/modules/media/application/commands/upload-media.command.ts` |
| Media service | `src/modules/media/application/services/media.service.ts` |
| Upload config | `src/modules/media/interface/config/upload.config.ts` |
| Storage port | `src/modules/media/domain/ports/media-storage.port.ts` |
| Image storage (VPS/S3) | `skill-nestjs-image-storage` |
| Error handling | `skill-nestjs-error-handling` |

## Existing project alignment

This repo already has `src/modules/media`. When extending:

- Keep **Clean Architecture** layers matching `src/modules/auth`.
- Map DB records → `MediaResponseDto` via `MediaMapper` — never expose `storageKey` or disk paths in public APIs.
- Embed media in other modules as `media: MediaResponseDto | null`.
- Controllers follow 3-step pattern: Command → Service → Mapper.

## Patterns

- [Media Handling — Full Implementation Guide](patterns/MEDIA_HANDLING.md)

## Do's and Don'ts

| Do | Don't |
|------|----------|
| ✅ Use `MediaKind` enum + `MediaKindVO` for type detection | ❌ Inline string unions `'image' \| 'video'` |
| ✅ Use `MediaUploadPolicy` for constraints | ❌ Hardcode `5 * 1024 * 1024` in controllers |
| ✅ Use `StorageKeyVO.generate()` for file paths | ❌ Use `originalname` as disk name |
| ✅ Use `MediaStoragePort` for storage | ❌ Import `fs` or `@aws-sdk` in domain/application |
| ✅ Return `MediaResponseDto` via `MediaMapper` | ❌ Return Prisma models or raw objects |
| ✅ Use `UploadMediaCommand.fromFile()` in controllers | ❌ Pass raw Multer file deep into services |
| ✅ Use `MediaService` from feature modules | ❌ Copy upload logic into product/user modules |
| ✅ Follow `src/modules/auth` layer layout | ❌ Put business logic in controllers |
| ✅ Use `file-type` for magic bytes validation | ❌ Rely on client-provided Content-Type (`mimetype`) |

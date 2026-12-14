---
name: media_handling
description: Media handling patterns - upload, retrieval, storage, security for NestJS Clean Architecture
---

# Media Handling Pattern

Media handling covers upload, retrieval, storage, and security for file-based resources.

## Flow

```
Controller (creates UploadMediaCommand)
    ↓
Service (validates → stores → persists)
    ↓
MediaMapper.toResponse(entity) → MediaResponseDto
```

## 3. Controller response pattern

Controllers follow the 3-step pattern. Return `MediaResponseDto` directly — the global interceptor wraps the envelope.

```typescript
// 1. Extract & Transform: Multer File -> Command
const command = UploadMediaCommand.fromFile(file, userId);

// 2. Delegate: Service executes business logic and returns a Domain Entity
const mediaEntity = await this.mediaService.processAndStore(command);

// 3. Map: Domain Entity -> Response DTO
return MediaMapper.toResponse(mediaEntity);
```

**Single fetch — JSON shape:**

```json
{
  "status": "success",
  "message": "Media fetched successfully",
  "data": {
    "media": {
      "id": "1234567890123456789",
      "url": "https://api.example.com/v1/media/1234567890123456789/image",
      "fileName": "2025-05-16-a1b2c3d4.webp",
      "originalName": "photo.png",
      "mimeType": "image/webp",
      "size": 48291,
      "type": "image",
      "extension": "webp",
      "thumbnailUrl": "https://api.example.com/v1/media/1234567890123456789/thumbnail",
      "createdAt": "2025-05-16T10:00:00.000Z"
    }
  }
}
```

**Multi fetch — JSON shape** (`data.media` is always an array):

```json
{
  "status": "success",
  "message": "Media list fetched successfully",
  "data": {
    "media": [
      {
        "id": "1234567890123456789",
        "url": "https://api.example.com/v1/media/1234567890123456789/image",
        "fileName": "2025-05-16-a1b2c3d4.webp",
        "originalName": "photo-a.png",
        "mimeType": "image/webp",
        "size": 48291,
        "type": "image",
        "extension": "webp",
        "thumbnailUrl": "https://api.example.com/v1/media/1234567890123456789/thumbnail",
        "createdAt": "2025-05-16T10:00:00.000Z"
      },
      {
        "id": "9876543210987654321",
        "url": "https://api.example.com/v1/media/9876543210987654321/image",
        "fileName": "2025-05-16-b2c3d4e5.webp",
        "originalName": "photo-b.png",
        "mimeType": "image/webp",
        "size": 31840,
        "type": "image",
        "extension": "webp",
        "thumbnailUrl": "https://api.example.com/v1/media/9876543210987654321/thumbnail",
        "createdAt": "2025-05-16T11:30:00.000Z"
      }
    ]
  }
}
```

## 4. Recommended folder / module structure

Mirror `src/modules/auth`:

```text
src/modules/media/
├── media.module.ts
├── application/
│   ├── di-tokens.ts
│   ├── commands/
│   │   ├── upload-media.command.ts
│   │   └── delete-media.command.ts
│   ├── mappers/
│   │   └── media.mapper.ts
│   ├── use-cases/
│   │   ├── upload-media.usecase.ts
│   │   └── delete-media.usecase.ts
│   └── services/
│       └── media-quota.service.ts
├── domain/
│   ├── entities/
│   │   └── media.entity.ts
│   ├── enums/
│   │   ├── media-kind.enum.ts
│   │   └── storage-disk.enum.ts
│   ├── errors/
│   │   ├── media-not-found.error.ts
│   │   └── media-quota-exceeded.error.ts
│   ├── policies/
│   │   └── media-upload.policy.ts
│   ├── ports/
│   │   ├── media.repository.port.ts
│   │   ├── media-storage.port.ts
│   │   ├── media-scan.port.ts
│   │   └── image-processing.port.ts
│   └── value-objects/
│       └── media-kind.vo.ts
└── interface/
    ├── config/
    │   └── upload.config.ts
    ├── controllers/
    │   └── media.controller.ts
    ├── dto/
    │   ├── request/
    │   │   └── upload-media-request.dto.ts
    │   └── response/
    │       ├── media-response.dto.ts
    │       └── media-detail-response.dto.ts
    └── swagger/
        └── media.swagger.ts
```

Other modules import `MediaModule` and inject `MediaService` — they do **not** reimplement upload.

---


## 5. Upload handling guidelines

1. **Accept** multipart field `file` (single) or `files` (multiple, max N).
2. **Validate** size, MIME via **magic bytes** using `file-type` (never trust client `Content-Type`), extension allowlist.
3. **Scan** buffer for malware via `ScanPort` (e.g., `clamscan`).
4. **Normalize** images to WebP via `ImageProcessingPort` (e.g., `sharp`).
5. **Generate** safe `storageKey` (date prefix + nanoid + extension).
6. **Persist** file via `MediaStoragePort.save(buffer)`.
7. **Create** DB row with snowflake `id`, `userId`, metadata.
8. **Return** `{ media: MediaObjectDefault }` inside `data` via mapper — not `{ url: '...' }` alone.
9. **Other modules** store only `mediaId`; embed full object on read via join + mapper.

---

## 6. Single and multiple file upload examples

### Layer split — Policy vs Mechanism

```text
domain/
└── policies/
    └── media-upload.policy.ts     ← Business rules (what's allowed)

interface/
└── config/
    └── upload.config.ts           ← NestJS/Multer wiring (how it's enforced)
```

> **Principle:** The domain defines _what_ is allowed (file size, MIME types, max count). The interface layer decides _how_ to enforce it (Multer, ParseFilePipe). If you swap Multer for Busboy tomorrow, domain doesn't change.

---

### Step 1 — Domain Policy (pure values, zero framework imports)

```typescript
// domain/policies/media-upload.policy.ts

/**
 * Media Upload Policy — SSOT for upload constraints.
 *
 * Pure values. No NestJS, no Multer, no framework imports.
 * Consumed by interface layer to build framework-specific guards.
 * Pure: no framework or I/O dependencies.
 */
export const MediaUploadPolicy = {
  /** Maximum file size in bytes */
  maxFileSize: 5 * 1024 * 1024, // 5 MB

  /** Maximum files per bulk upload request */
  maxBulkCount: 10,

  /** Allowed MIME types — whitelist */
  allowedMimeTypes: [
    'image/jpeg',
    'image/png',
    'image/webp',
    'image/gif',
    'application/pdf',
  ] as const,

  /** Blocked extensions — security blacklist */
  blockedExtensions: ['.exe', '.sh', '.php', '.js', '.bat', '.cmd'] as const,
} as const;

export type AllowedMimeType = (typeof MediaUploadPolicy.allowedMimeTypes)[number];
```

---

### Step 2 — Interface Config (consumes policy, builds NestJS wiring)

```typescript
// interface/config/upload.config.ts
import { MulterOptions } from '@nestjs/platform-express/multer/interfaces/multer-options.interface';
import { memoryStorage } from 'multer';
import {
  MaxFileSizeValidator,
  FileTypeValidator,
  ParseFilePipe,
} from '@nestjs/common';
import { MediaUploadPolicy } from '../../domain/policies/media-upload.policy';

/** Convert MIME array → regex for NestJS FileTypeValidator */
const MIME_REGEX = new RegExp(
  `^(${MediaUploadPolicy.allowedMimeTypes.map((m) => m.replace('/', '\\/')).join('|')})$`,
);

/**
 * Multer options — memory storage + hard size limit from policy.
 * Memory storage is fine for images/documents (a few MB). For video/audio (large files) use disk
 * storage in a temp dir or a presigned direct-to-S3 upload, otherwise concurrent uploads exhaust RAM.
 */
export const UPLOAD_MULTER_OPTIONS: MulterOptions = {
  storage: memoryStorage(),
  limits: { fileSize: MediaUploadPolicy.maxFileSize, files: 1, fields: 10 },
};

/**
 * ParseFilePipe — file required (POST upload)
 * NestJS 11+ FileTypeValidator checks the file's magic number (not only the client mimetype).
 * The use case still re-detects the type from the bytes (FileTypeDetectorPort) — that result is the source of truth.
 */
export const mediaFileValidationPipe = new ParseFilePipe({
  validators: [
    new MaxFileSizeValidator({ maxSize: MediaUploadPolicy.maxFileSize }),
    new FileTypeValidator({ fileType: MIME_REGEX }),
  ],
  fileIsRequired: true,
});

/** 
 * ParseFilePipe — file optional (PATCH update)
 * NOTE: As above, use a custom MagicByteValidator for strict verification.
 */
export const mediaFileOptionalValidationPipe = new ParseFilePipe({
  validators: [
    new MaxFileSizeValidator({ maxSize: MediaUploadPolicy.maxFileSize }),
    new FileTypeValidator({ fileType: MIME_REGEX }),
  ],
  fileIsRequired: false,
});
```

---

### Single file upload

```typescript
@Post('upload')
@Version(API_VERSIONS.V1)
@HttpCode(HttpStatus.CREATED)
@UseGuards(AuthGuard('AccessToken'))
@UseInterceptors(FileInterceptor('file', UPLOAD_MULTER_OPTIONS))
@ApiConsumes('multipart/form-data')
@ApiDoc(mediaSwagger.uploadSingle)
async uploadSingle(
  @UserId() userId: number,
  @UploadedFile(mediaFileValidationPipe)
  file: Express.Multer.File,
): Promise<MediaResponseDto> {
  // 1. Extract & Transform: Multer File -> Command
  const command = UploadMediaCommand.fromFile(file, userId);

  // 2. Delegate: Service executes business logic and returns a Domain Entity
  const mediaEntity = await this.mediaService.processAndStore(command);

  // 3. Map: Domain Entity -> Response DTO
  return MediaMapper.toResponse(mediaEntity);
}
```

### Multiple file upload (bulk)

```typescript
@Post('upload/bulk')
@Version(API_VERSIONS.V1)
@HttpCode(HttpStatus.CREATED)
@UseGuards(AuthGuard('AccessToken'))
@UseInterceptors(FilesInterceptor('files', MediaUploadPolicy.maxBulkCount, UPLOAD_MULTER_OPTIONS))
@ApiConsumes('multipart/form-data')
@ApiDoc(mediaSwagger.uploadMultiple)
async uploadMultiple(
  @UserId() userId: number,
  @UploadedFiles(
    new ParseFilePipe({
      validators: [
        new MaxFileSizeValidator({ maxSize: MediaUploadPolicy.maxFileSize }),
        new FileTypeValidator({ fileType: MIME_REGEX }),
      ],
      fileIsRequired: true,
    }),
  )
  files: Express.Multer.File[],
): Promise<MediaResponseDto[]> {
  if (!files.length) {
    throw new BadRequestException('At least one file is required');
  }

  // 1. Extract & Transform: Multer Files -> Commands
  const commands = files.map((f) => UploadMediaCommand.fromFile(f, userId));

  // 2. Delegate: Service executes business logic and returns Domain Entities
  const mediaEntities = await Promise.all(
    commands.map((cmd) => this.mediaService.processAndStore(cmd)),
  );

  // 3. Map: Domain Entities -> Response DTOs
  return mediaEntities.map((entity) => MediaMapper.toResponse(entity));
}
```

## 7. Media type detection logic

### Layer placement (Clean Architecture)

```text
domain/
├── enums/
│   └── media-kind.enum.ts        ← SSOT for allowed kinds
├── value-objects/
│   └── media-kind.vo.ts          ← Encapsulates detection + validation
```

> Detection is **domain logic** — it decides what _kind_ a file is. It belongs in the domain layer, not in a utility or controller.

---

### Step 1 — Domain Enum (SSOT)

```typescript
// domain/enums/media-kind.enum.ts

export enum MediaKind {
  IMAGE = 'image',
  VIDEO = 'video',
  AUDIO = 'audio',
  DOCUMENT = 'document',
  ARCHIVE = 'archive',
  OTHER = 'other',
}
```

---

### Step 2 — Value Object (encapsulates detection)

```typescript
// domain/value-objects/media-kind.vo.ts
import { MediaKind } from '../enums/media-kind.enum';

/** MIME → MediaKind lookup (SSOT — add new types here) */
const MIME_TO_KIND = new Map<string, MediaKind>([
  ['image/jpeg', MediaKind.IMAGE],
  ['image/png', MediaKind.IMAGE],
  ['image/webp', MediaKind.IMAGE],
  ['image/gif', MediaKind.IMAGE],
  ['video/mp4', MediaKind.VIDEO],
  ['video/webm', MediaKind.VIDEO],
  ['audio/mpeg', MediaKind.AUDIO],
  ['audio/wav', MediaKind.AUDIO],
  ['application/pdf', MediaKind.DOCUMENT],
  ['application/msword', MediaKind.DOCUMENT],
  ['application/vnd.openxmlformats-officedocument.wordprocessingml.document', MediaKind.DOCUMENT],
  ['application/zip', MediaKind.ARCHIVE],
  ['application/x-zip-compressed', MediaKind.ARCHIVE],
]);

/** Extension → MediaKind fallback (used when MIME is ambiguous) */
const EXT_TO_KIND = new Map<string, MediaKind>([
  ['jpg', MediaKind.IMAGE],
  ['jpeg', MediaKind.IMAGE],
  ['png', MediaKind.IMAGE],
  ['webp', MediaKind.IMAGE],
  ['gif', MediaKind.IMAGE],
  ['mp4', MediaKind.VIDEO],
  ['webm', MediaKind.VIDEO],
  ['mov', MediaKind.VIDEO],
  ['mp3', MediaKind.AUDIO],
  ['wav', MediaKind.AUDIO],
  ['ogg', MediaKind.AUDIO],
  ['pdf', MediaKind.DOCUMENT],
  ['doc', MediaKind.DOCUMENT],
  ['docx', MediaKind.DOCUMENT],
  ['zip', MediaKind.ARCHIVE],
  ['rar', MediaKind.ARCHIVE],
]);

/**
 * MediaKind Value Object
 *
 * Immutable. Created via factory methods.
 * Encapsulates the detection strategy: MIME first → extension fallback → OTHER.
 */
export class MediaKindVO {
  private constructor(public readonly value: MediaKind) {
    Object.freeze(this);
  }

  /** Primary factory — resolve from MIME type + original filename */
  /** Kind from a MIME type detected server-side from magic bytes (never from the client). */
  static fromMime(detectedMime: string): MediaKindVO {
    return new MediaKindVO(MIME_TO_KIND.get(detectedMime.toLowerCase()) ?? MediaKind.OTHER);
  }

  /** Convenience — create from a known enum value (e.g., from DB) */
  static from(kind: MediaKind): MediaKindVO {
    return new MediaKindVO(kind);
  }

  /** Type guards */
  isImage(): boolean {
    return this.value === MediaKind.IMAGE;
  }

  isVideo(): boolean {
    return this.value === MediaKind.VIDEO;
  }

  equals(other: MediaKindVO): boolean {
    return this.value === other.value;
  }

  toString(): string {
    return this.value;
  }
}
```

---

### Step 3 — Usage in Command & Service

```typescript
// application/commands/upload-media.command.ts
import { MediaKindVO } from '../../domain/value-objects/media-kind.vo';

export class UploadMediaCommand {
  private constructor(
    public readonly buffer: Buffer,
    public readonly userId: bigint,
    public readonly originalFilename: string,   // display only — never used for type detection or paths
  ) {}

  static fromFile(file: Express.Multer.File, userId: bigint): UploadMediaCommand {
    // No client mimetype / extension here: the use case detects the real type from the bytes.
    return new UploadMediaCommand(file.buffer, userId, file.originalname);
  }
}
```

```typescript
// application/use-cases/upload-media.usecase.ts
import { Inject, Injectable, Logger } from '@nestjs/common';
import { UploadMediaCommand } from '../commands/upload-media.command';
import { MalwareDetectedError } from '../../domain/errors/malware-detected.error';
import { UnsupportedMediaTypeError } from '../../domain/errors/unsupported-media-type.error';
import { MediaUploadPolicy } from '../../domain/policies/media-upload.policy';
import { MediaKindVO } from '../../domain/value-objects/media-kind.vo';
import { FileTypeDetectorPort } from '../../domain/ports/file-type-detector.port';
import { MediaEntity } from '../../domain/entities/media.entity';
import { 
  MEDIA_STORAGE_PORT, 
  MEDIA_REPOSITORY_PORT, 
  MEDIA_SCAN_PORT, 
  IMAGE_PROCESSING_PORT,
  FILE_TYPE_DETECTOR_PORT,
} from '../di-tokens';
import { MediaStoragePort } from '../../domain/ports/media-storage.port';
import { MediaRepositoryPort } from '../../domain/ports/media.repository.port';
import { ScanPort } from '../../domain/ports/media-scan.port';
import { ImageProcessingPort } from '../../domain/ports/image-processing.port';
import { StorageKeyVO } from '../../domain/value-objects/storage-key.vo';
import { FileSizeVO } from '../../domain/value-objects/file-size.vo';

@Injectable()
export class UploadMediaUseCase {
  private readonly logger = new Logger(UploadMediaUseCase.name);

  constructor(
    @Inject(MEDIA_STORAGE_PORT) private readonly storage: MediaStoragePort,
    @Inject(MEDIA_REPOSITORY_PORT) private readonly repo: MediaRepositoryPort,
    @Inject(MEDIA_SCAN_PORT) private readonly scanner: ScanPort,
    @Inject(IMAGE_PROCESSING_PORT) private readonly imageProcessor: ImageProcessingPort,
    @Inject(FILE_TYPE_DETECTOR_PORT) private readonly fileTypeDetector: FileTypeDetectorPort,
  ) {}

  async execute(command: UploadMediaCommand): Promise<MediaEntity> {
    let buffer = command.buffer;

    // 0. Detect the REAL type from magic bytes (file-type behind FileTypeDetectorPort)
    const detected = await this.fileTypeDetector.detect(buffer);              // { mime, ext } | null
    if (!detected || !MediaUploadPolicy.isAllowedMime(detected.mime)) {
      throw new UnsupportedMediaTypeError();                                  // DomainError, 415
    }
    const kind = MediaKindVO.fromMime(detected.mime);
    let extension = detected.ext;

    // 1. Malware Scan (ClamAV)
    const isClean = await this.scanner.scan(buffer);
    if (!isClean) {
      throw new MalwareDetectedError();                                       // DomainError, 422
    }

    // 2. Image Processing & WebP Normalization (Sharp)
    if (kind.isImage()) {
      // Magic bytes validation happens securely inside the imageProcessor adapter
      const processed = await this.imageProcessor.convertToWebp(buffer);
      buffer = processed.buffer;
      extension = 'webp';
    }

    // 3. Generate Secure Storage Key (nanoid)
    const storageKey = StorageKeyVO.generate(extension);

    // 4. Persist to Storage (VPS/S3)
    await this.storage.save(buffer, storageKey.key);

    // 5. Create & Save Domain Entity
    const media = new MediaEntity({
      userId: command.userId,
      storageKey: storageKey.key,
      originalName: StorageKeyVO.sanitizeOriginalName(command.originalFilename),
      mimeType: kind.isImage() ? 'image/webp' : detected.mime,   // server-detected, never client-provided
      size: FileSizeVO.of(buffer.length),
      kind,
    });

    await this.repo.save(media);
    this.logger.log(`Media uploaded successfully: ${media.id}`);
    
    return media;
  }
}
```

---

### Why this approach?

| Concern | How it's handled |
|---|---|
| **SSOT** | `MediaKind` enum is the single source — DB, API, and detection all reference it |
| **Encapsulation** | Kind mapping is inside `MediaKindVO.fromMime()`; the MIME comes from magic-byte detection, never from the client |
| **Immutability** | `Object.freeze(this)` — value objects are never mutated after creation |
| **Extensibility** | Add a new MIME/extension → update one `Map` entry, nothing else changes |
| **Pure** | `MediaKindVO.fromMime('image/png')` — pure function, no dependencies |
| **Clean Architecture** | Lives in `domain/value-objects/` — no imports from application or infrastructure |
| **Type safety** | `kind.isImage()` instead of `kind === 'image'` — no magic strings |

## 8. File size value object

```typescript
// domain/value-objects/file-size.vo.ts

/**
 * FileSize Value Object — encapsulates byte size + human-readable formatting.
 * Pure domain. No framework imports.
 */
export class FileSizeVO {
  private static readonly UNITS = ['B', 'KB', 'MB', 'GB', 'TB'] as const;

  private constructor(public readonly bytes: number) {
    Object.freeze(this);
  }

  static of(bytes: number): FileSizeVO {
    return new FileSizeVO(bytes);
  }

  /** Human-readable string: "4.7 MB" */
  formatted(): string {
    if (this.bytes === 0) return '0 B';
    const i = Math.floor(Math.log(this.bytes) / Math.log(1024));
    const value = this.bytes / Math.pow(1024, i);
    return `${value.toFixed(i === 0 ? 0 : 1)} ${FileSizeVO.UNITS[i]}`;
  }

  exceedsLimit(maxBytes: number): boolean {
    return this.bytes > maxBytes;
  }
}
```

---

## 9. Storage key value object

```typescript
// domain/value-objects/storage-key.vo.ts
import { extname } from 'path';
import { nanoid } from 'nanoid';

const UNSAFE = /[^a-zA-Z0-9._-]/g;

/**
 * StorageKey Value Object — generates safe, unique file paths.
 * Pure domain. No framework imports.
 */
export class StorageKeyVO {
  private constructor(
    public readonly key: string,
    public readonly fileName: string,
    public readonly extension: string,
  ) {
    Object.freeze(this);
  }

  /** Generate a date-prefixed unique storage key: `2025/05/16/2025-05-16-a1b2c3d4.webp` */
  static generate(extension: string): StorageKeyVO {
    const ext = extension.replace(/^\./, '').toLowerCase() || 'bin';
    const date = new Date().toISOString().slice(0, 10);
    const random = nanoid(11).toLowerCase();
    const fileName = `${date}-${random}.${ext}`;
    const [y, m, d] = date.split('-');
    const key = `${y}/${m}/${d}/${fileName}`;
    return new StorageKeyVO(key, fileName, ext);
  }

  /** Extract extension from filename with MIME fallback */
  static extractExtension(filename: string, fallbackMime?: string): string {
    const ext = extname(filename).slice(1).toLowerCase();
    if (ext) return ext;
    if (fallbackMime?.includes('webp')) return 'webp';
    if (fallbackMime?.includes('jpeg')) return 'jpg';
    return 'bin';
  }

  /** Sanitize user-provided filename for display only (never use as disk name) */
  static sanitizeOriginalName(name: string): string {
    const base = name.replace(/[/\\]/g, '').replace(UNSAFE, '_').slice(0, 200);
    return base || 'file';
  }
}
```

---

## 10. Storage — Port + Adapter

### Domain Port (what the service needs)

```typescript
// domain/ports/media-storage.port.ts

export interface StorageMetadata {
  contentType: string;
  contentLength: number;
  lastModified?: Date;
}

export interface MediaStoragePort {
  /** Store a buffer at the given key */
  save(buffer: Buffer, key: string, contentType?: string): Promise<void>;

  /** Read full file into memory — use for small files (images, thumbnails) */
  read(key: string): Promise<Buffer>;

  /** Stream file — use for large files (video, documents) to avoid memory spikes */
  readStream(key: string): Promise<NodeJS.ReadableStream>;

  /** Delete a single file by key */
  delete(key: string): Promise<void>;

  /** Bulk delete — efficient for cleaning up user media on account deletion */
  deleteMany(keys: string[]): Promise<void>;

  /** Check if a file exists without reading it */
  exists(key: string): Promise<boolean>;

  /** Get file metadata (size, content type) without downloading */
  getMetadata(key: string): Promise<StorageMetadata | null>;

  /** Copy a file to a new key — useful for versioning or duplication */
  copy(sourceKey: string, destinationKey: string): Promise<void>;

  /** Build a public URL for the given key */
  getPublicUrl(key: string): string;

  /** Generate a time-limited signed URL for private access */
  getSignedUrl?(key: string, expiresInSec: number): Promise<string>;
}
```

### Strategy Table

| Strategy | When | DB stores | API returns |
|---|---|---|---|
| **Local (VPS)** | Default; single server | `StorageKeyVO.key` | `url` → API or Nginx alias |
| **S3 / MinIO** | Scale-out, multi-instance | Key + bucket | `url` or `publicUrl` |
| **CDN** | Public assets | Origin key | `publicUrl` on CDN domain |
| **Signed URL** | Private assets | Key | `signedUrl` with TTL |

> Swap adapter via DI — service never imports `fs` or `@aws-sdk`. Never return `storageKey` in public APIs.

---

## 11. Infrastructure adapters

### Local (VPS) adapter

```typescript
// infrastructure/storage/local-media-storage.adapter.ts
import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import * as fs from 'fs/promises';
import * as fsSync from 'fs';
import * as path from 'path';
import { MediaStoragePort, StorageMetadata } from '../../domain/ports/media-storage.port';

@Injectable()
export class LocalMediaStorageAdapter implements MediaStoragePort {
  private readonly logger = new Logger(LocalMediaStorageAdapter.name);
  private readonly root: string;
  private readonly baseUrl: string;

  constructor(private readonly config: ConfigService) {
    this.root = config.getOrThrow<string>('STORAGE_ROOT');
    this.baseUrl = config.getOrThrow<string>('API_BASE_URL');
  }

  /** Resolve key to absolute path with traversal guard */
  private resolveSafe(key: string): string {
    const resolved = path.resolve(this.root, key);
    if (!resolved.startsWith(path.resolve(this.root))) {
      throw new Error(`Path traversal detected: ${key}`);
    }
    return resolved;
  }

  async save(buffer: Buffer, key: string, contentType?: string): Promise<void> {
    const fullPath = this.resolveSafe(key);
    await fs.mkdir(path.dirname(fullPath), { recursive: true });
    await fs.writeFile(fullPath, buffer);
    this.logger.debug(`Saved ${buffer.length} bytes → ${key}`);
  }

  async read(key: string): Promise<Buffer> {
    return fs.readFile(this.resolveSafe(key));
  }

  async readStream(key: string): Promise<NodeJS.ReadableStream> {
    return fsSync.createReadStream(this.resolveSafe(key));
  }

  async delete(key: string): Promise<void> {
    await fs.unlink(this.resolveSafe(key)).catch(() => {});
  }

  async deleteMany(keys: string[]): Promise<void> {
    await Promise.allSettled(keys.map((k) => this.delete(k)));
  }

  async exists(key: string): Promise<boolean> {
    return fs
      .access(this.resolveSafe(key))
      .then(() => true)
      .catch(() => false);
  }

  async getMetadata(key: string): Promise<StorageMetadata | null> {
    try {
      const stat = await fs.stat(this.resolveSafe(key));
      return {
        contentType: 'application/octet-stream',
        contentLength: stat.size,
        lastModified: stat.mtime,
      };
    } catch {
      return null;
    }
  }

  async copy(sourceKey: string, destinationKey: string): Promise<void> {
    const destPath = this.resolveSafe(destinationKey);
    await fs.mkdir(path.dirname(destPath), { recursive: true });
    await fs.copyFile(this.resolveSafe(sourceKey), destPath);
  }

  getPublicUrl(key: string): string {
    return `${this.baseUrl}/v1/media/stream/${encodeURIComponent(key)}`;
  }
}
```

### S3 adapter

```typescript
// infrastructure/storage/s3-media-storage.adapter.ts
import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  HeadObjectCommand,
  CopyObjectCommand,
} from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import { MediaStoragePort, StorageMetadata } from '../../domain/ports/media-storage.port';

@Injectable()
export class S3MediaStorageAdapter implements MediaStoragePort {
  protected readonly logger = new Logger(S3MediaStorageAdapter.name);
  protected readonly s3: S3Client;
  protected readonly bucket: string;
  protected readonly region: string;

  constructor(protected readonly config: ConfigService) {
    this.region = config.getOrThrow('AWS_REGION');
    this.bucket = config.getOrThrow('AWS_S3_BUCKET');
    this.s3 = new S3Client({ region: this.region });
  }

  async save(buffer: Buffer, key: string, contentType = 'application/octet-stream'): Promise<void> {
    await this.s3.send(
      new PutObjectCommand({
        Bucket: this.bucket,
        Key: key,
        Body: buffer,
        ContentType: contentType,
      }),
    );
    this.logger.debug(`Saved ${buffer.length} bytes → s3://${this.bucket}/${key}`);
  }

  async read(key: string): Promise<Buffer> {
    const res = await this.s3.send(new GetObjectCommand({ Bucket: this.bucket, Key: key }));
    return Buffer.from(await res.Body!.transformToByteArray());
  }

  async readStream(key: string): Promise<NodeJS.ReadableStream> {
    const res = await this.s3.send(new GetObjectCommand({ Bucket: this.bucket, Key: key }));
    return res.Body as NodeJS.ReadableStream;
  }

  async delete(key: string): Promise<void> {
    await this.s3.send(new DeleteObjectCommand({ Bucket: this.bucket, Key: key }));
  }

  async deleteMany(keys: string[]): Promise<void> {
    if (!keys.length) return;
    // S3 DeleteObjects supports max 1000 keys per request
    const chunks = this.chunkArray(keys, 1000);
    for (const chunk of chunks) {
      await this.s3.send(
        new DeleteObjectsCommand({
          Bucket: this.bucket,
          Delete: { Objects: chunk.map((Key) => ({ Key })) },
        }),
      );
    }
    this.logger.debug(`Bulk deleted ${keys.length} objects from s3://${this.bucket}`);
  }

  async exists(key: string): Promise<boolean> {
    try {
      await this.s3.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key }));
      return true;
    } catch {
      return false;
    }
  }

  async getMetadata(key: string): Promise<StorageMetadata | null> {
    try {
      const head = await this.s3.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key }));
      return {
        contentType: head.ContentType ?? 'application/octet-stream',
        contentLength: head.ContentLength ?? 0,
        lastModified: head.LastModified,
      };
    } catch {
      return null;
    }
  }

  async copy(sourceKey: string, destinationKey: string): Promise<void> {
    await this.s3.send(
      new CopyObjectCommand({
        Bucket: this.bucket,
        CopySource: `${this.bucket}/${sourceKey}`,
        Key: destinationKey,
      }),
    );
  }

  getPublicUrl(key: string): string {
    return `https://${this.bucket}.s3.${this.region}.amazonaws.com/${key}`;
  }

  async getSignedUrl(key: string, expiresIn = 3600): Promise<string> {
    return getSignedUrl(
      this.s3,
      new GetObjectCommand({ Bucket: this.bucket, Key: key }),
      { expiresIn },
    );
  }

  /** Chunk array for S3 batch limits */
  private chunkArray<T>(arr: T[], size: number): T[][] {
    const result: T[][] = [];
    for (let i = 0; i < arr.length; i += size) {
      result.push(arr.slice(i, i + size));
    }
    return result;
  }
}
```

### MinIO adapter (S3-compatible)

```typescript
// infrastructure/storage/minio-media-storage.adapter.ts
import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { S3Client } from '@aws-sdk/client-s3';
import { S3MediaStorageAdapter } from './s3-media-storage.adapter';

/**
 * MinIO is S3-compatible — extend S3 adapter, override only client config + URL.
 * All methods (save, read, delete, copy, etc.) are inherited.
 */
@Injectable()
export class MinioMediaStorageAdapter extends S3MediaStorageAdapter {
  protected override readonly logger = new Logger(MinioMediaStorageAdapter.name);

  constructor(config: ConfigService) {
    super(config);
    // Protected fields allow clean override — no `as any` needed
    (this as any).s3 = new S3Client({
      region: config.getOrThrow('MINIO_REGION'),
      endpoint: config.getOrThrow('MINIO_ENDPOINT'),
      credentials: {
        accessKeyId: config.getOrThrow('MINIO_ACCESS_KEY'),
        secretAccessKey: config.getOrThrow('MINIO_SECRET_KEY'),
      },
      forcePathStyle: true,
    });
    (this as any).bucket = config.getOrThrow('MINIO_BUCKET');
  }

  override getPublicUrl(key: string): string {
    const endpoint = this.config.getOrThrow('MINIO_ENDPOINT');
    const bucket = this.config.getOrThrow('MINIO_BUCKET');
    return `${endpoint}/${bucket}/${key}`;
  }
}
```

> **Better MinIO approach** — if full control is needed, create a standalone adapter that directly constructs its own `S3Client` without extending:

```typescript
// Alternative: standalone MinIO adapter with no inheritance
@Injectable()
export class MinioMediaStorageAdapter implements MediaStoragePort {
  private readonly logger = new Logger(MinioMediaStorageAdapter.name);
  private readonly s3: S3Client;
  private readonly bucket: string;

  constructor(private readonly config: ConfigService) {
    this.bucket = config.getOrThrow('MINIO_BUCKET');
    this.s3 = new S3Client({
      region: config.getOrThrow('MINIO_REGION'),
      endpoint: config.getOrThrow('MINIO_ENDPOINT'),
      credentials: {
        accessKeyId: config.getOrThrow('MINIO_ACCESS_KEY'),
        secretAccessKey: config.getOrThrow('MINIO_SECRET_KEY'),
      },
      forcePathStyle: true,
    });
  }

  // ... implement all MediaStoragePort methods (same as S3 adapter)
}
```

### Module registration — factory provider

```typescript
// media.module.ts
import { Module } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { MEDIA_STORAGE_PORT } from './application/di-tokens';
import { LocalMediaStorageAdapter } from './infrastructure/storage/local-media-storage.adapter';
import { S3MediaStorageAdapter } from './infrastructure/storage/s3-media-storage.adapter';
import { MinioMediaStorageAdapter } from './infrastructure/storage/minio-media-storage.adapter';
import { MediaService } from './application/services/media.service';

const STORAGE_ADAPTERS: Record<string, new (config: ConfigService) => MediaStoragePort> = {
  local: LocalMediaStorageAdapter,
  s3: S3MediaStorageAdapter,
  minio: MinioMediaStorageAdapter,
};

@Module({
  providers: [
    {
      provide: MEDIA_STORAGE_PORT,
      useFactory: (config: ConfigService) => {
        const driver = config.get<string>('STORAGE_DRIVER', 'local');
        const AdapterClass = STORAGE_ADAPTERS[driver];
        if (!AdapterClass) {
          throw new Error(`Unknown STORAGE_DRIVER: "${driver}". Valid: ${Object.keys(STORAGE_ADAPTERS).join(', ')}`);
        }
        return new AdapterClass(config);
      },
      inject: [ConfigService],
    },
    MediaService,
  ],
})
export class MediaModule {}
```

### DI Token

```typescript
// application/di-tokens.ts
export const MEDIA_STORAGE_PORT = Symbol('MEDIA_STORAGE_PORT');
export const MEDIA_REPOSITORY_PORT = Symbol('MEDIA_REPOSITORY_PORT');
```

### Service injection

```typescript
// application/services/media.service.ts
@Injectable()
export class MediaService {
  constructor(
    @Inject(MEDIA_STORAGE_PORT)
    private readonly storage: MediaStoragePort,

    @Inject(MEDIA_REPOSITORY_PORT)
    private readonly repo: MediaRepositoryPort,
  ) {}
}
```

> **Why `useFactory` over `useClass` ternary?** The factory validates the driver at boot time, gives a clear error message for typos, and the adapter map is trivially extensible — add Cloudinary by adding one line to `STORAGE_ADAPTERS`.

---

## 12. Security guidelines

- Authenticate upload/delete/list; validate **ownership** (`userId` on media row).
- Max file size per endpoint and global config.
- MIME allowlist + magic-byte verification for images.
- Block executable extensions (`.exe`, `.sh`, `.php`, `.js`).
- Sanitize `originalName` for display only; never use as disk name.
- Prevent path traversal: normalize keys, reject `..` and absolute paths.
- Private media: require auth on stream endpoint; no public listing by id guess.
- Rate-limit upload endpoints.
- Scan optionally (ClamAV) for documents in high-security deployments.
- Do not log file buffers or signed URLs with secrets.

---

## 13. Validation guidelines

```typescript
// interface/dto/request/upload-media-request.dto.ts
import { IsEnum, IsOptional, IsString, MaxLength } from 'class-validator';
import { MediaKind } from '../../../domain/enums/media-kind.enum';

export class UploadMediaRequestDto {
  @IsOptional()
  @IsEnum(MediaKind)
  kind?: MediaKind;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  altText?: string;
}
```

| Check | Where |
|---|---|
| File size | `MediaUploadPolicy` → `ParseFilePipe` / Multer limits |
| MIME / extension | Magic bytes: `FileTypeValidator` (pipe) + `FileTypeDetectorPort` in the use case → `MediaKindVO.fromMime()` |
| Quota | `MediaQuotaService` before storage |
| Ownership | Service on get/delete/stream |
| `mediaId` FK | Other module validates existence + ownership when attaching |

---

## 14. Error handling guidelines

Use domain errors (bubble to `GlobalExceptionFilter`, rendered as RFC 9457). Nest exceptions only in pipes/guards at the HTTP boundary:

| Case                     | Exception / Domain error        |
| ------------------------ | ------------------------------- |
| Invalid file size        | `PayloadTooLargeException` → 413 (Multer limit / pipe) |
| Unsupported file type    | `UnsupportedMediaTypeError` → 415 |
| Malware detected         | `MalwareDetectedError` → 422    |
| Media not found          | `MediaNotFoundError` → 404      |
| Not owner                | `MediaNotFoundError` → 404 (don't reveal other users' media) |
| Quota exceeded           | `MediaQuotaExceededError` → 409 |
| Storage failure          | `MediaStorageError` → 503       |
| Missing file on disk     | `MediaNotFoundError` → 404      |

Never return partial media objects on error. Return standard `ErrorApiResponse` envelope.

---

## 15. Integration with other modules

### Write — store `mediaId` FK only

```typescript
// product create/update DTO
mediaId?: string | null;

// product service
const command = UploadMediaCommand.fromFile(file, userId);
const mediaEntity = await this.mediaService.processAndStore(command);
await this.productRepo.updateMediaId(productId, BigInt(mediaEntity.id));
```

### Read — embed full `MediaResponseDto` via mapper

```typescript
// product mapper
media: product.media
  ? MediaMapper.toResponse(product.media)
  : null;
```

### Rules

- Write APIs → reference media by `id` only
- Read APIs → expand to full `MediaResponseDto` via join + mapper
- Never add `imageUrl: string` fields — always use `media.url`
- Import `MediaModule` → inject `MediaService` — never reimplement upload

---

## 16. Coding style

- Strict TypeScript; no `any` on media objects
- SSOT: enums in `domain/enums/`, value objects in `domain/value-objects/`
- One mapper: `MediaMapper.toResponse(entity): MediaResponseDto`
- ISO 8601 strings for dates in JSON
- Snowflake IDs as `string` in API
- Swagger `@ApiProperty` on every response field

---

## Mandatory rules

| ✅ Do | ❌ Never |
|---|---|
| Use `MediaKind` enum + `MediaKindVO` for type detection | Inline string unions `'image' \| 'video'` |
| Use `MediaUploadPolicy` for constraints | Hardcode `5 * 1024 * 1024` in controllers |
| Use `StorageKeyVO.generate()` for file paths | Use `originalname` as disk name |
| Use `MediaStoragePort` for storage | Import `fs` or `@aws-sdk` in domain/application |
| Return `MediaResponseDto` via `MediaMapper` | Return Prisma models or raw objects |
| Use `UploadMediaCommand.fromFile()` in controllers | Pass raw Multer file deep into services |
| Use `MediaService` from feature modules | Copy upload logic into product/user modules |
| Follow `src/modules/auth` layer layout | Put business logic in controllers |
| Use `file-type` for magic bytes validation | Rely on client-provided Content-Type (`mimetype`) |

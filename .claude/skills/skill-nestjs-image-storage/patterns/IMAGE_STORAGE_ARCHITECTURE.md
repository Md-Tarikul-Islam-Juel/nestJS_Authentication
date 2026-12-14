---
name: image_storage
description: Image/file storage, VPS vs S3, uploads, migration path for NestJS backend
---

# Image Storage Architecture

**Universal image storage** for the project: product images, user avatars, or any other image use the same storage module (`platform/storage`), key format, and CRUD. One config (e.g. `IMAGE_STORAGE_ROOT`, `IMAGE_STORAGE_PUBLIC_BASE_URL`), one place to add S3 later. How images are stored: VPS disk now, optional S3 later. Aligns with [ARCHITECTURE_PRINCIPLES.md](../../skill-nestjs-architecture/patterns/ARCHITECTURE_PRINCIPLES.md) and [PROJECT_STRUCTURE.md](../../skill-nestjs-project-structure/patterns/PROJECT_STRUCTURE.md).

---

## 1. Image Storage Flow (forward only)



### 1.1 VPS-Optimized Architecture (Asynchronous)

![VPS Architecture Flow](./image_upload_ltr_modern_color.svg)

### 1.2 Image Upload Flow (Step-by-Step)

End-to-end flow from the user selecting a file to the key being saved with the product/variant.

```mermaid
%%{init: {"theme":"base", "themeVariables": {"fontSize":"18px","fontFamily":"Inter, system-ui, sans-serif", "primaryColor": "#eef2ff", "lineColor": "#6366f1"}}}%%
sequenceDiagram
    autonumber
    actor User
    participant Client as Angular Frontend
    participant API as NestJS Controller
    participant Service as Image Services
    participant Disk as VPS NVMe Disk
    participant DB as Postgres DB

    box rgba(99, 102, 241, 0.05) Phase 1: Upload Image
    User->>Client: Select image (JPEG, PNG, WebP)
    Client->>Client: Validate file type locally
    Client->>API: POST /v1/product/upload-image (FormData)
    
    activate API
    API->>Service: Pass file.buffer
    activate Service
    Service->>Service: detectImageFormat() (Magic Bytes)
    Service->>Service: convertToWebP() via Sharp
    Service->>Service: generateStorageKey() (yyyy/mm/dd/uuid.webp)
    Service->>Disk: resolvePath(), mkdir(), writeFile()
    Service->>DB: INSERT Media row
    Service-->>API: Return { mediaId, storageKey }
    deactivate Service
    
    API-->>Client: 201 Created { mediaId, storageKey }
    deactivate API
    
    Client->>Client: Store mediaId in form/dialog state
    Client-->>User: Render Preview (by mediaId)
    end

    box rgba(16, 185, 129, 0.05) Phase 2: Persist Product
    User->>Client: Click Submit (Save Product)
    Client->>API: POST/PATCH Product (payload includes mediaId)
    
    activate API
    API->>DB: Link products.mediaId (FK to Media table)
    API-->>Client: 200 OK (Product Saved)
    deactivate API
    end
```

> [!NOTE] 
> **Two-Phase Architecture Summary**
> The backend never accepts the client’s filename. Instead:
> 1. **Upload Phase**: Image is uploaded and converted to WebP server-side. The backend generates a secure key, stores it, and returns a `mediaId`.
> 2. **Persist Phase**: The client passes *only* the `mediaId` in the subsequent Create/Update Product payload.

---


## 2. File / Image Storage Strategy

### 2.1 Current: VPS disk (100 GB NVMe)

- **Capacity:** ~50k images/year at ~300 KB each ≈ 15 GB/year; 100 GB is sufficient for several years with headroom.
- **Path:** One configurable root (e.g. `STORAGE_ROOT`). All image files are stored under an **`images`** subfolder: **`<STORAGE_ROOT>/images/{year}/{month}/{day}/{yyyy-mm-dd-id}.webp`** — e.g. `./storage/images/2025/12/31/2025-12-31-x7f2k9m4p1q.webp`. The DB stores only the relative key (e.g. `2025/12/31/2025-12-31-x7f2k9m4p1q.webp`). Use **zero-padded** month and day (01–12, 01–31). See §2.5.
- **Database:** Store **relative paths** only (e.g. `2025/12/31/2025-12-31-x7f2k9m4p1q.webp`). No absolute server paths. This keeps storage backend swappable.

### 2.2 Future: Migrate to S3 (or S3-compatible)

- When moving to S3, the same relative paths can be used as object keys. No schema change required.
- Application code must **not** depend on concrete storage; it depends on a **port** (interface). Adapters implement the port:
  - **Now:** VPS filesystem adapter (writes/reads under `STORAGE_ROOT`).
  - **Later:** S3 adapter (same interface, different implementation).
- Only configuration and adapter wiring change; use-cases and controllers stay unchanged (DIP, OCP).

### 2.3 Frontend conversion and backend WebP enforcement

**Frontend (Angular):** Convert images to WebP in the browser before upload when possible (e.g. canvas or library). Reduces payload size and offloads server processing. This is **optional for performance**; the backend must not rely on it.

**Backend (security — never trust client):** The API can be called without the frontend (e.g. Postman, script, bypass). So the backend **must** enforce that only WebP is stored:

1. **Validate by magic bytes** (not `Content-Type` or filename). Detect actual format of the uploaded bytes.
2. **If already WebP** → pass malware scan → `StoragePort.save(key, buffer)`.
3. **If not WebP but accepted** (JPEG, PNG, GIF, TIFF, AVIF) → convert to WebP server-side with **sharp** (`sharp(buffer, { limitInputPixels: 40_000_000, failOn: 'error' }).rotate().webp()` — `rotate()` applies EXIF orientation, metadata is stripped by default) → then save. On conversion failure, reject (400).
   - **HEIC/HEIF:** prebuilt `sharp` binaries cannot decode HEIC (patent-encumbered codec). Accept it only if you ship a libvips build with libheif; otherwise reject (415) and let the client convert.
   - **SVG:** **reject**. SVG is XML that can carry scripts and external references (XXE/SSRF during rasterization); converting it is not worth the risk.
4. **If not accepted** (unknown type, SVG, double extension, or invalid) → reject (415 for an unsupported type, 400 for a corrupt file). Never store non-WebP.
5. **Decompression bombs:** a tiny file can declare a 100k×100k image. Always set `limitInputPixels` and reject files above it (413).

**Result:** Only WebP is ever written to `STORAGE_ROOT`; stored key always ends in `.webp` (e.g. `2025/12/31/2025-12-31-x7f2k9m4p1q.webp`). Frontend conversion is an optimization; backend conversion is the security guarantee.

| Backend receives (magic bytes)  | Action                               | Stored  |
| ------------------------------- | ------------------------------------ | ------- |
| WebP                            | Accept after scan; re-encode with sharp (strips metadata) | `.webp` |
| JPEG, PNG, GIF, TIFF, AVIF      | Convert to WebP; save                | `.webp` |
| HEIC                            | Only with a libheif-enabled libvips; otherwise reject (415) | `.webp` |
| SVG                             | Reject (415)                         | —       |
| Other / unknown / invalid       | Reject (415 / 400)                   | —       |

### 2.4 File naming (storage key)

**Do not use the client’s filename** for the stored file or for the path. Generate the **storage key** (file path) **server-side only**.

| Format (only acceptable)                | Example key                   |
| --------------------------------------- | ----------------------------- |
| **`{year}/{month}/{day}/{yyyy-mm-dd-id}.webp`**    | **`2025/12/31/2025-12-31-x7f2k9m4p1q.webp`** |

This is the **only** acceptable storage key format. The implementation generates and validates keys strictly against this pattern (see `platform/storage/image/util/storage-key.util.ts`: `generateStorageKey()`, `isValidStorageKey()`, and `STORAGE_KEY_EXAMPLE`). No other pattern (e.g. year/month only, UUID only) is allowed. Short id = **nanoid** (see below).

- **Extension:** Always `.webp` (all inputs are converted to WebP before save). Do not use the client-provided filename or extension for the path.
- **Display name (optional):** If you need to show an “original filename” in the UI, store it in the **database** only (e.g. `original_filename` column). Never use it to build the storage path or to read from disk.
- **Uniqueness:** Storage key must be unique. Use **nanoid** for the short id (no collision; same day can have many files).

**Short id: nanoid.** Generate a new nanoid for each upload (e.g. length 11, URL-safe alphabet `A-Za-z0-9_-`). Use **lowercase** in the key (e.g. pass custom alphabet or lowercase the result). Example: `2025/12/31/2025-12-31-x7f2k9m4p1q.webp`. No coordination needed; short and S3-friendly.

#### S3-friendly key rules (when you move to S3)

| Rule                           | Example                                                                        | Why                                                                                                                       |
| ------------------------------ | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------- |
| **Zero-pad month and day**     | `2025/01/05/2025-01-05-x7f2k9m4p1q.webp` (not `2025/1/5/...`)                             | Lexicographic sort and prefix listing work correctly; `listObjectsV2` with prefix `2025/01/` returns all January objects. |
| **Lowercase key**              | `2025/12/31/2025-12-31-x7f2k9m4p1q.webp` — nanoid and extension lowercase                 | S3 keys are case-sensitive; lowercase avoids cross-OS and CDN quirks; URLs stay consistent.                               |
| **Relative key only**          | `2025/12/31/2025-12-31-x7f2k9m4p1q.webp` (no leading or trailing `/`)                     | S3 object key must not start/end with slash; same key works for VPS path and S3.                                          |
| **Short id**                   | Use **nanoid** (default alphabet is URL-safe; use lowercase in key)            | Avoids encoding issues in URLs and S3.                                                                                    |
| **Set metadata on write (S3)** | `Content-Type: image/webp`, optional `Cache-Control: public, max-age=31536000` | S3 serves correct MIME; CDN/browser caching without extra config.                                                         |

### 2.5 PostgreSQL and storage flow

**Store the file name (key) in PostgreSQL.** After saving the file to storage (VPS or S3), persist the **storage key** in Postgres — e.g. column `storage_key` or `image_path` — with the value `2025/12/31/2025-12-31-x7f2k9m4p1q.webp` (relative path only, no `STORAGE_ROOT` prefix). The same key is used for VPS now and S3 later.

**Get file from storage:** When you need the image, read the **key from PostgreSQL** (e.g. `SELECT storage_key FROM ... WHERE id = ?`), then use that key to get the file from storage: `StoragePort.get(key)` for a stream or `StoragePort.getUrl(key)` for a URL. Do **not** list the filesystem; always get the key from the DB first, then pass it to the storage port.

| Step          | Action                                                                                                                     |
| ------------- | -------------------------------------------------------------------------------------------------------------------------- |
| **On upload** | Save file to storage → get key (e.g. `2025/12/31/2025-12-31-x7f2k9m4p1q.webp`) → **save key in PostgreSQL** (e.g. on the entity row). |
| **On read**   | **Get key from PostgreSQL** → call `StoragePort.get(key)` or `StoragePort.getUrl(key)` → return stream or URL to client.   |

Single pattern: **`{year}/{month}/{day}/{yyyy-mm-dd-id}.webp`** (e.g. `2025/12/31/2025-12-31-x7f2k9m4p1q.webp`). Use it everywhere: path in storage, column in Postgres, and when calling the storage port. Index the key column if you query by it. Paginate and filter in the DB; never list files from disk.

---

## 3. Security (image storage)

| Area                 | Practice                                                                                                                                                                                                                                                                                                                          |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Upload**           | Authenticate and authorize. **Format:** Validate by **magic bytes** (never trust client). If WebP → save; if JPEG/PNG/GIF/etc. (allowlist) → convert to WebP then save; else reject. Ensures only WebP is stored even if API is called without frontend. Enforce max file size; reject path traversal; generate keys server-side. |
| **WebP enforcement** | Backend must **verify** actual content (magic bytes). If not WebP, either convert to WebP or reject. Never store non-WebP. Frontend conversion (Angular) is optional and for performance only; backend conversion is the security guarantee against bypass.                                                                       |
| **Storage keys**     | Keys must be **opaque** (no user-controlled path). Resolve key → path only inside the adapter; never concatenate user input with `STORAGE_ROOT`.                                                                                                                                                                                  |
| **Read / download**  | **Public** images (product photos) may be served directly by Nginx. **Private** images must pass an authorization check per request: serve through the API, or let Nginx call the API with `auth_request` / `X-Accel-Redirect`, or issue short-lived signed URLs. Never serve private files from a public directory. Disable directory listing.                                                                                                                                                 |
| **Nginx**            | Use **HTTPS only** (TLS 1.2+). Disable directory listing for upload locations. Set safe headers (X-Content-Type-Options, etc.). Optionally rate-limit upload endpoints. If serving files directly, alias to `STORAGE_ROOT` with `internal` or auth if needed.                                                                     |
| **Filesystem**       | Directories `0750` (the `x` bit is needed to enter a directory), files `0640`, owned by the app user; mount the volume `noexec`; never run as root. Nginx serves files with `X-Content-Type-Options: nosniff` and a fixed `Content-Type: image/webp`.                                                                                                                                                                                                                            |
| **Secrets**          | No secrets in code; use env/ConfigService. If you add S3 later, store credentials in env or secret manager.                                                                                                                                                                                                                       |
| **Malware**          | Scan at upload (before write). `ScanPort` → **ClamAV in-house** using the **`clamscan`** npm package to pipe directly to the local daemon. Save only if clean (see §3.1).                                                                                                                                                             |
| **Audit**            | Log upload/delete and sensitive read access with request ID; no PII in logs.                                                                                                                                                                                                                                                      |

### 3.1 Malware scanning and Nginx direct serve (minimal, in-house)

Scan **at upload** in the API (before write). Only the API writes to `STORAGE_ROOT`, so anything Nginx serves from disk is already scanned — no scan on read.

| Step         | In-house                                                                                                            |
| ------------ | ------------------------------------------------------------------------------------------------------------------- |
| **Scan**     | `ScanPort` → **ClamAV** on same VPS. Use the **`clamscan`** npm package to pipe the buffer directly to the local `clamd` socket/TCP. |
| **Save**     | If clean → `StoragePort.save(key, buffer)`. If not → reject (400 Bad Request).                                                  |
| **Nginx**    | Serves **public** images from `STORAGE_ROOT` directly (only the API writes, after scan). Private images go through an authorization check (see §3). |
| **Optional** | Cron: periodic `clamscan` over `STORAGE_ROOT`; on hit quarantine + alert.                                           |

**Implementation:** Domain `ScanPort`. Infrastructure `ClamAvScanAdapter` uses the `clamscan` npm package.
- **Install:** `npm install clamscan` (Node) + `apt install clamav-daemon` (VPS).
- **Use-case:** `ImageUploadService` calls `validate` → `ScanPort.scan(buffer)` → if clean, `save()`.

---

## 4. Migration Path: VPS → S3

1. **Today:** Implement `StoragePort` and `VpsFileStorageAdapter`; all uploads go to `STORAGE_ROOT`; DB stores relative keys only.
2. **When moving:** Add `S3StorageAdapter` implementing `StoragePort`; copy existing files from VPS to S3 (e.g. rclone or one-off script) preserving key structure.
3. **Switch:** Change env to `STORAGE_DRIVER=s3`, wire S3 adapter in DI; restart. No use-case or API contract changes.
4. **Optional:** Serve URLs via app proxy (e.g. `GET /api/files/:key`) so frontend never cares whether backend uses VPS or S3.

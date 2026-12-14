# NestJS Authentication — Clean Architecture

## Architecture
- `Interface (Controller) → Application (Service/UseCase) → Domain (Entity/Port) ← Infrastructure (Adapter)`
- Domain: pure TypeScript (entities, value objects, ports). No NestJS, no Prisma.
- Application: orchestration only; depends on domain ports via DI tokens, never on `platform/*` or interface DTOs.
- Infrastructure: every file is `*.adapter.ts` and implements a domain port.
- Interface: controllers + class-validator DTOs; Swagger docs live in `interface/swagger/`.
- Structure reference: `guideline/PROJECT_STRUCTURE.md`.

## Coding Standards
- Strict TypeScript; Prisma only inside repository adapters.
- RFC 7807 (Problem Details) for errors; domain errors extend `DomainError`.
- Barrel exports (`index.ts`) at layer boundaries.
- Patterns and naming: `.claude/skills/skill-nestjs-*` — load only the skill relevant to the task.

## Token Budget Rules
- Do NOT spawn subagents, agent pipelines, or workflows unless the user explicitly asks.
- Read only the files and line ranges needed; prefer targeted search over whole-file or whole-folder reads.
- Do not scan `.claude/workspaces/` or `graphify-out/` unless the user asks or the task clearly needs them.
- Do not print skill banners.
- Keep replies short: what changed, how it was verified, what is left.

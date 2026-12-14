# NestJS Authentication — Clean Architecture

## Architecture
- `interface → application → domain ← infrastructure`; full law auto-loads from `.claude/rules/rule-nestjs-architectural-law.md` when editing `src/**/*.ts`. Patterns: skills `nestjs-*`.

## Coding Standards
- Strict TypeScript; Prisma only inside repository adapters.
- Errors via global `ProblemDetailsFilter` (`/auth/*` → `{success, message}`, others → RFC 7807); domain errors extend `DomainError`.
- Barrel exports (`index.ts`) at layer boundaries.
- No tests: never write test files, test configs or test dependencies (no `*.spec.ts`, `*.e2e-spec.ts`, Jest). Verify via `tsc --noEmit`, eslint, `npm run build`.

## Skill Use
- Before writing or reviewing code, invoke the 1–2 `nestjs-*` skills that match the task (e.g. endpoint → rest-api + code-structure; schema → database-standards; error → error-handling). Never load all of them.
- Skip skills for trivial edits (typos, renames, config tweaks) and pure questions you can answer from code already in context.
- A loaded skill stays in context — don't re-invoke it in the same session unless it was compacted away.
- Open a skill's `reference.md` only when the task touches that detail area.

## Token Budget Rules
- Do NOT spawn subagents, agent pipelines, or workflows unless the user explicitly asks.
- Read only the files and line ranges needed; prefer targeted search over whole-file or whole-folder reads.
- Do not scan `.claude/workspaces/` or `graphify-out/` unless the user asks or the task clearly needs them.
- Do not print skill banners.
- Keep replies short: what changed, how it was verified, what is left.

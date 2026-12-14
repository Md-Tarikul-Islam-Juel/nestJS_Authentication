# NestJS Authentication — Clean Architecture

## Architecture
- `interface → application → domain ← infrastructure`; full law auto-loads from `.claude/rules/rule-nestjs-architectural-law.md` when editing `src/**/*.ts`. Patterns: skills `nestjs-*`.

## Coding Standards
- Strict TypeScript; Prisma only inside repository adapters (`*.repository.adapter.ts`) and Prisma mappers.
- IDs: Snowflake `BigInt` generated in the use case (`nextSnowflakeId()`), serialized as strings in JSON.
- Naming: `*.usecase.ts`, ports `domain/ports/*.port.ts` ↔ adapters `infrastructure/**/*.adapter.ts`; layers `interface/ → application/ → domain/ ← infrastructure/`.
- Errors via the global exception filter as RFC 9457 / RFC 7807 Problem Details (`application/problem+json`) on every route; domain errors extend `DomainError` with a code from `ERROR_CODES`.
- Barrel exports (`index.ts`) at layer boundaries.
- No tests: never write test files, test configs or test dependencies (no `*.spec.ts`, `*.e2e-spec.ts`, Jest). Verify via `tsc --noEmit`, eslint, `npm run build`.

## Skill Use
- Before writing or reviewing code, invoke the 1–2 `nestjs-*` skills that match the task (e.g. endpoint → rest-api + code-structure; schema → database-standards; error → error-handling). Never load all of them.
- Skip skills for trivial edits (typos, renames, config tweaks) and pure questions you can answer from code already in context.
- A loaded skill stays in context — don't re-invoke it in the same session unless it was compacted away.
- Open a skill's `reference.md` only when the task touches that detail area.

## Graph Use (graphify)
- Code graph lives in `graphify-out/` (code-only AST build, no LLM cost; scope set by `.graphifyignore`).
- Locate before reading: for "where is X / what uses X / how does A reach B", query the graph first, then open only the cited `file:line` ranges.
  - `graphify explain "X" --budget 600`: one symbol and its neighbors.
  - `graphify query "<question>" --budget 800`: broad context. Add `--dfs` to trace one chain.
  - `graphify affected "X" --depth 2`: blast radius before changing or renaming X.
  - `graphify path "A" "B"`: how two components connect.
- Prefer `grep`/`rg` when the exact identifier is known and only usages are needed. It's cheaper than a graph query.
- Never `cat`/Read `graph.json` or `graph.html`. Read `GRAPH_REPORT.md` only for whole-architecture questions.
- The graph updates itself: a `PostToolUse` hook runs `graphify update .` in the background after every `.ts`/`.js` edit, and git hooks run it on commit and checkout. Don't run it manually, except `graphify update . --force` after large deletions.
- If a query result looks stale or misses a symbol that exists, run `graphify update .` once, then retry. Don't fall back to whole-folder reads.

## Token Budget Rules
- Do NOT spawn subagents, agent pipelines, or workflows unless the user explicitly asks.
- Read only the files and line ranges needed; prefer targeted search over whole-file or whole-folder reads.
- Do not scan `.claude/workspaces/` unless the user asks or the task clearly needs it. Access `graphify-out/` only through the `graphify` CLI (see Graph Use).
- Keep replies short: what changed, how it was verified, what is left.

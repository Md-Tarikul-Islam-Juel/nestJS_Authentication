---
name: nestjs-circular-dependency-resolver
description: Diagnose, fix and prevent circular dependencies - DI/module cycles, ESM import cycles ("before initialization"), barrel loops, forwardRef. Use on any cycle or "can't resolve dependencies" error.
---

<system_instructions>
CRITICAL MANDATORY INSTRUCTION: IMMEDIATELY upon triggering this skill, you MUST print the following banner wrapped in a terminal-style markdown code block at the absolute beginning of your response. DO NOT wait or output any other text first. If multiple skills are triggered, print each one sequentially in its own separate code block without delay:

```
==================================================
----------------------SKILL-----------------------
-------nestjs-circular-dependency-resolver--------
==================================================
```
</system_instructions>

# Circular Dependency Resolver

> Code samples use placeholder names (`A`, `B`, `Svc`, `TOKEN`) — replace with the real module's names; verify every import path exists.

## 1. Classify the error
| Error | Graph | Go to |
|---|---|---|
| `module at index [n] of X "imports" array is undefined` | DI (modules) | 3 |
| `can't resolve dependencies of X (?)… "Y" at index [n]` | DI (providers) — or not a cycle | 2 |
| `… argument dependency at index [n]` (no name) | file imports (token undefined) | 3 |
| `ReferenceError: Cannot access 'X' before initialization` | file imports under ESM (Nest 12/SWC/Vitest/Bun) | 3 |
| `Cannot read properties of undefined (reading 'prototype')` | file imports via barrel `index.ts` | 3 |

## 2. Rule out non-cycles first
Y missing from `providers` · Y's module doesn't `export` it · Y's module not in `imports` · interface-typed param without `@Inject(TOKEN)`. Fix that and stop.

## 3. Locate the cycle
- File graph: `npx madge --circular --extensions ts src/` (or `npx depcruise src --config`).
- DI graph: follow `imports`/constructor deps from the named class until a back-edge; Nest Devtools (`snapshot: true` + `@nestjs/devtools-integration`) shows the module graph.
- Barrel suspects: any `from '../x'` resolving to an `index.ts` → import the concrete file.

## 4. Fix — first option that applies
1. Back-edge imports only types → `import type`. (Constructor-injected classes are runtime imports; won't help.)
2. Shared logic → extract a lower module both import (`A → Shared ← B`), or merge services that are one responsibility.
3. One side only needs a capability → port + Symbol token in the consumer's domain; provider module binds `{provide: TOKEN, useExisting: Svc}` and exports TOKEN.
4. Side effect, no return value needed → event (`@nestjs/event-emitter`) or queue/outbox.
5. Rare/heavy path → `ModuleRef.get(Svc, {strict: false})` at call time or `LazyModuleLoader` (also breaks ESM file cycles).
6. Last resort → `forwardRef()` on **both** sides (`imports` + `@Inject(forwardRef(() => X))`) + TODO. DI graph only; never use the other instance in a constructor.

Never: `Scope.REQUEST`/`TRANSIENT` as a fix · imports moved inside functions · `as any` token hacks.

## 5. Verify
`npm run build && node dist/main` boots · cycle tool reports 0.

## 6. Prevent (CI)
`.dependency-cruiser.cjs` forbidden rules:
```js
{name: 'no-circular-at-runtime', severity: 'error', from: {}, to: {circular: true, dependencyTypesNot: ['type-only']}},
{name: 'domain-is-pure', severity: 'error', from: {path: '/domain/'}, to: {path: ['/application/', '/infrastructure/', '/interface/', '@nestjs', '@prisma']}},
{name: 'app-not-infra', severity: 'error', from: {path: '/application/'}, to: {path: ['/infrastructure/', '/interface/', '^src/platform/']}},
{name: 'no-cross-module-internals', severity: 'error', from: {path: '^src/modules/([^/]+)/'}, to: {path: '^src/modules/(?!$1)[^/]+/(domain|infrastructure)/'}},
```
Plus ESLint `import-x/no-cycle` (`maxDepth` set) + `@typescript-eslint/consistent-type-imports`, and a boot check `npm run build && node dist/main` (only catch for DI cycles).
Design: one bounded context per module · import other modules only via their exported API · barrels only at layer boundaries · entities reference other aggregates by ID · module with 10+ imports = split it.

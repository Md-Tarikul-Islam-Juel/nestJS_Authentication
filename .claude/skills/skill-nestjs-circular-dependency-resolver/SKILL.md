---
name: nestjs-circular-dependency-resolver
description: Detect, diagnose and remove circular dependencies in NestJS - module cycles, provider cycles, barrel-file import loops, "Nest can't resolve dependencies", forwardRef, madge. Use for any cycle error or A→B→A dependency question.
---

# Circular Dependency Resolver

## Recognize the error
| Symptom | Cycle type |
|---|---|
| `module at index [n] of X "imports" array is undefined` | module ↔ module (direct or transitive) |
| `can't resolve dependencies of XService (?)… argument "YService" at index [0]` | provider ↔ provider, or Y not exported/imported |
| `… argument dependency at index [0]` (no name) | file-level import cycle → token is `undefined` |
| `Cannot read properties of undefined (reading 'prototype')` / class `undefined` at decorator time | barrel `index.ts` re-export loop |

Not every "can't resolve" is a cycle: first check the provider is in `providers`, exported by its module, and that module is in `imports`; interface-typed params need `@Inject(TOKEN)`.

## Diagnose
1. Start from the module/service named in the error; list its `imports` / constructor deps.
2. Open each dependency and look for a back-reference (direct or via a third module).
3. Check barrels: a file importing `'../order'` (index) that re-exports something importing back. Import the concrete file instead.
4. Automate: `npx madge --circular --extensions ts src/` (graph: `--image graph.svg`, needs Graphviz). Add it to CI.
5. Verify the fix: boot the app (`npm run build && node dist/main`) and madge reports no cycles.

## Fix (preferred order)
1. **Remove the reason**: move the shared logic down into its own module both import (`A → Shared ← B`), or merge two services that are really one responsibility.
2. **Port inversion** (Clean Architecture): consumer defines a port + Symbol token in its domain; provider module binds it (`{provide: USER_LOOKUP_PORT, useExisting: UserService}`) and exports the token. Dependency now points one way.
3. **Events** for side effects (`@nestjs/event-emitter` or an outbox/queue): `emit('order.created', evt)` + `@OnEvent('order.created')`; no synchronous back-call.
4. **Lazy lookup** for rare paths: `ModuleRef.get(Svc, {strict: false})` / `LazyModuleLoader` — loses compile-time wiring, use sparingly.
5. **`forwardRef()` last resort** — both sides: `imports: [forwardRef(() => BModule)]` and `@Inject(forwardRef(() => BService))`. Leave a TODO to remove it.

## Prevent
- One bounded context per module; never import another module's internals or its `index.ts` from inside it — only its exported public API.
- Within a module, barrels only at layer boundaries; files inside a layer import siblings directly.
- Domain never imports outward; entity relation cycles use IDs, not object graphs.
- Watch for god modules (10+ imports) and modules importing each other's services just for one lookup → use a port.

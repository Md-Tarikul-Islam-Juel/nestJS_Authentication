---
name: graphify
description: "Build and query a knowledge graph from code, docs, or any input. Use /graphify to extract structure, /graphify query to traverse relationships, /graphify update for incremental sync."
trigger: /graphify
---

# /graphify — Codebase Knowledge Graph

Turns any directory into a queryable knowledge graph. Extraction is deterministic (AST for code) + semantic (LLM for docs/papers). Outputs `graph.json`, `graph.html`, and `GRAPH_REPORT.md`.

## LLM Workflow (step-by-step)

### Phase 1 — Build the graph

```
/graphify <path>                # Full build
/graphify <path> --update       # Incremental (only changed files since last manifest)
/graphify <path> --mode deep    # More aggressive INFERRED edges
/graphify <path> --directed     # Preserve edge direction (calls, imports, implements)
```

What happens under the hood:
1. **Detect** — scans directory, classifies files (code/docs/paper/image/video), counts words, skips binaries/sensitive paths
2. **AST extract** (code only) — structural edges: imports, class hierarchies, function calls, exports. Zero LLM cost.
3. **Semantic extract** (docs/papers/images) — dispatches subagents per chunk (20-25 files each). Extracts concepts, citations, rationale, cross-file relationships.
4. **Merge** — AST + semantic combined, deduplicated by node ID
5. **Build** — NetworkX graph, community detection (Louvain), cohesion scoring
6. **Analyze** — god nodes (highest degree), surprising connections (inter-community bridges)
7. **Label** — each community gets a 2-5 word name
8. **Export** — `graph.json` (node-link data), `graph.html` (interactive vis), `GRAPH_REPORT.md` (audit)

### Phase 2 — Query the graph

```
/graphify query "<question>"              # BFS — broad context, nearest neighbors first
/graphify query "<question>" --dfs        # DFS — trace a specific dependency chain
/graphify query "<question>" --budget N   # Cap answer at N tokens
/graphify path "<NodeA>" "<NodeB>"        # Shortest path between two concepts
/graphify explain "<NodeName>"            # Everything connected to one node
```

**Query resolution process:**
1. Parse the question into concept tokens
2. Match tokens against node labels and IDs in `graph.json`
3. Traverse graph from matched nodes (BFS or DFS)
4. Collect edges, source files, communities
5. Synthesize answer citing `source_file` and `source_location`
6. Save result back to graph via `save-result` (closes feedback loop for future updates)

## Command Reference

| Command | Purpose |
|---------|---------|
| `/graphify .` | Full build on current directory |
| `/graphify . --update` | Incremental — only changed/new files |
| `/graphify . --mode deep` | Richer inference, more edges |
| `/graphify . --directed` | DiGraph — preserves source→target direction |
| `/graphify . --no-viz` | Skip HTML, just report + JSON |
| `/graphify . --watch` | File watcher — auto-rebuild on code changes |
| `/graphify . --obsidian` | Export Obsidian vault (one note per node) |
| `/graphify query "X"` | BFS traversal — broad context |
| `/graphify query "X" --dfs` | DFS — trace a specific path |
| `/graphify path "A" "B"` | Shortest path between two nodes |
| `/graphify explain "N"` | Single-node deep dive |
| `/graphify add <url>` | Fetch URL, add to corpus, auto-update |
| `/graphify . --cluster-only` | Re-run clustering on existing graph |
| `/graphify . --svg` | Export graph.svg (Notion, GitHub embeds) |
| `/graphify . --graphml` | Export for Gephi, yEd |
| `/graphify . --neo4j` | Export Cypher for Neo4j |

## Prerequisites

```bash
pip install graphifyy           # system pip
uv tool install graphifyy       # or via uv (preferred)
# Video support:
pip install 'graphifyy[video]'  # adds yt-dlp + whisper
```

## Graph Data Structure

### Node
```json
{
  "id": "order_createordercommand",        // {parentDir}_{filename}_{symbol}
  "label": "CreateOrderCommand",           // human-readable
  "file_type": "code|document|paper|image|rationale|concept",
  "source_file": "src/modules/order/application/commands/create-order.command.ts",
  "source_location": null,                 // line number or section
  "community": 3                           // assigned by Louvain clustering
}
```

### Edge
```json
{
  "source": "order_createordercommand",
  "target": "order_orderport",
  "relation": "calls|implements|references|cites|conceptually_related_to|shares_data_with|semantically_similar_to|rationale_for",
  "confidence": "EXTRACTED|INFERRED|AMBIGUOUS",
  "confidence_score": 0.85,               // 1.0 for EXTRACTED, 0.55-0.95 for INFERRED, 0.1-0.3 for AMBIGUOUS
  "source_file": "src/modules/order/...",
  "weight": 1.0
}
```

### Hyperedge (3+ nodes sharing a pattern)
```json
{
  "id": "auth_flow",
  "label": "Authentication Flow",
  "nodes": ["auth_guard", "jwt_strategy", "auth_controller"],
  "relation": "participate_in",
  "confidence": "INFERRED"
}
```

## Edge Types

| Relation | Meaning | Example |
|----------|---------|---------|
| `calls` | Function/method invocation | Controller → Service |
| `implements` | Interface/abstract class realization | RepositoryImpl → IRepository |
| `references` | Import, type reference, config usage | Module → ConfigService |
| `conceptually_related_to` | Same domain concept, no direct link | Two validators for same entity |
| `shares_data_with` | Common DTO, shared state, same table | Two services using same Prisma model |
| `semantically_similar_to` | Same problem, different solutions | JWT auth vs session auth |
| `rationale_for` | Design decision explains a component | ADR → implementation |

## Confidence Scoring (for INFERRED edges)

Pick exactly ONE value — never use 0.5:

| Score | Evidence Level |
|-------|---------------|
| 0.95 | Direct structural evidence (shared data structure, named cross-file reference) |
| 0.85 | Strong inference (clear functional alignment, no direct symbol link) |
| 0.75 | Reasonable inference (shared domain + similar shape, requires interpretation) |
| 0.65 | Weak inference (thematically related, no shape evidence) |
| 0.55 | Speculative but plausible (surface co-occurrence only) |

## Node ID Convention

Format: `{immediate_parent_dir}_{filename_no_ext}_{symbol_name}` — all lowercase, `[a-z0-9_]` only.

```
src/modules/auth/guards/jwt.guard.ts + class JwtAuthGuard
→ guards_jwt_jwtauthguard

src/modules/order/application/use-cases/create-order.use-case.ts + class CreateOrderUseCase
→ use_cases_create_order_createorderusecase
```

Top-level files (no parent dir) use just the filename stem.

## Output Files

| File | Purpose | When Generated |
|------|---------|---------------|
| `graph.json` | Node-link data (NetworkX format) | Always |
| `graph.html` | Interactive D3.js visualization | Unless `--no-viz` |
| `GRAPH_REPORT.md` | Audit: god nodes, surprises, questions, token cost | Always |
| `graph.svg` | Static vector export | With `--svg` |
| `graph.graphml` | Gephi/yEd import | With `--graphml` |
| `cypher.txt` | Neo4j import script | With `--neo4j` |
| `obsidian/` | One markdown note per node | With `--obsidian` |

## Integration with NestJS Pipeline

When `/command-nestjs-triple-stack` executes:
- **Node 2 (Knowledge Extraction)**: runs `/graphify .` automatically
- **Graph persists** across pipeline runs in `graphify-out/`
- **Subsequent queries** use the existing graph — no rebuild needed unless code changed
- **Incremental updates**: `/graphify . --update` re-extracts only changed files via manifest diff

When `/command-nestjs-dev-pipeline` executes:
- Graph is NOT auto-built (lightweight pipeline)
- If `graphify-out/graph.json` exists, the system may query it for context
- Manually run `/graphify . --update` after major changes

## How to Answer Questions Using the Graph

1. **Check if graph exists**: look for `graphify-out/graph.json`
2. **Parse the question**: extract key concepts, module names, function names
3. **Match to graph**: run `/graphify query "<concept>"` or `/graphify explain "<ModuleName>"`
4. **Read the result**: nodes with `source_file`, edges with `relation` and `confidence`
5. **Synthesize answer**: cite specific files and line numbers from `source_location`
6. **Note gaps**: if the graph lacks information, say so — don't hallucinate

## Common Query Patterns

| User asks | Graphify command |
|-----------|-----------------|
| "How does X work?" | `/graphify explain "X"` |
| "What depends on X?" | `/graphify query "X callers"` |
| "What does X connect to?" | `/graphify path "X" "Y"` |
| "Why was this built this way?" | Look for `rationale_for` edges from ADRs |
| "Is X related to Y?" | `/graphify path "X" "Y"` — if path exists, they're connected |
| "What's the architecture?" | Read `GRAPH_REPORT.md` → God Nodes section |

## Honesty Rules

- Never invent an edge. Mark uncertain connections AMBIGUOUS.
- Always quote `source_file` and `source_location` when citing.
- If the graph is empty or the path doesn't exist, say so.
- Token costs are tracked in `graphify-out/cost.json` — cumulative across all runs.
---
name: llm-wiki
description: "Query, ingest, or maintain the project LLM Wiki knowledge base. Use /llm-wiki to ask questions about business rules, domain logic, architecture decisions — anything documented in the wiki."
trigger: /llm-wiki
---

# /llm-wiki — Project Knowledge Base

Follows the Karpathy LLM Wiki pattern. A curated, version-controlled knowledge base optimized for LLM consumption. Stores business rules, domain concepts, architecture decisions, and source digests as concise markdown pages.

## LLM Workflow

### Phase 1 — Query (default)

```
/llm-wiki <question>
```

**Resolution process:**
1. Read `llm-wiki-docs/wiki/index.md` — the content catalog listing all pages with summaries
2. Parse the question into concept tokens (entity names, module names, domain terms)
3. Match tokens against index entries — select 1-5 most relevant pages
4. Read selected pages from `llm-wiki-docs/wiki/`
5. Synthesize answer with citations: `[source: wiki/entities/order.md]`
6. If no matching pages found, suggest running `ingest` to add relevant knowledge

### Phase 2 — Ingest

```
/llm-wiki ingest <source-file>
/llm-wiki ingest raw/features/coupon-module.md
```

**Ingestion process:**
1. Read the source file
2. Extract: entities, business rules, constraints, key decisions, terminology
3. Generate 1-3 wiki pages in the appropriate subdirectory:
   - `entities/` — domain models, aggregates, value objects
   - `concepts/` — architecture patterns, design decisions, workflows
   - `sources/` — digested summaries of raw documents
4. Update `index.md` with new page entries and summaries
5. Cross-link to existing related pages

### Phase 3 — Lint

```
/llm-wiki lint
```

**Checks:**
- All pages referenced in `index.md` exist
- No orphan pages (in wiki/ but not in index)
- Cross-reference links are valid (no broken `[[page]]` links)
- Pages have required sections (entity pages must have fields/constraints/relationships)
- Index summaries are under 200 chars

### Phase 4 — Structure

```
/llm-wiki structure
```

Prints the wiki tree with page counts and last-updated timestamps.

## Command Reference

| Command | Purpose |
|---------|---------|
| `/llm-wiki <question>` | Query the wiki — answer from stored knowledge |
| `/llm-wiki ingest <file>` | Feed a raw document into the wiki |
| `/llm-wiki ingest-module <path>` | Ingest an entire NestJS module (controller + service + entity + DTOs) |
| `/llm-wiki lint` | Validate wiki integrity |
| `/llm-wiki structure` | Show wiki tree and stats |
| `/llm-wiki outdated` | List pages not updated in 30+ days |

## Wiki Directory Structure

```
llm-wiki-docs/
├── wiki/
│   ├── index.md              # Content catalog (required)
│   ├── entities/              # Domain models
│   │   ├── order.md
│   │   ├── customer.md
│   │   └── product.md
│   ├── concepts/              # Architecture & design
│   │   ├── clean-architecture.md
│   │   ├── multi-tenancy.md
│   │   └── id-strategy.md
│   ├── workflows/             # Business processes
│   │   ├── order-lifecycle.md
│   │   └── payment-flow.md
│   └── sources/               # Raw document digests
│       ├── prd-order-module.md
│       └── adr-payment-gateway.md
└── raw/                       # Immutable source documents
    ├── features/
    ├── adrs/
    └── prds/
```

## Wiki Page Format

Every page must follow this structure for LLM readability:

```markdown
# Entity/Concept Name

## Summary
One sentence — what this is and why it exists.

## Key Facts
- Fact 1 (source: <file>)
- Fact 2 (source: <file>)

## Fields / Properties (entities only)
| Field | Type | Required | Constraints |
|-------|------|----------|-------------|
| id | BigInt | yes | Snowflake |
| status | Enum | yes | pending→approved→shipped |

## Relationships (entities only)
- belongs to [[Shop]] via shopId
- has many [[OrderLineItem]]

## Business Rules
- Rule 1: description
- Rule 2: description

## Related
- [[other-concept]] — brief reason for relationship
- [[another-entity]] — brief reason for relationship

## Last Updated
YYYY-MM-DD — <brief change note>
```

## Index Format (`index.md`)

```markdown
# LLM Wiki Index

## Entities
- [[order]] — Core order aggregate with lifecycle states
- [[customer]] — Customer profile with addresses and risk flags

## Concepts
- [[clean-architecture]] — Layer separation: Presentation→Application→Domain←Infrastructure
- [[id-strategy]] — Snowflake ID generation, BigInt storage, string serialization for JSON

## Workflows
- [[order-lifecycle]] — pending→hold→approved→processing→ready→courier_entry→handover→delivered

## Sources
- [[prd-order-module]] — Original PRD for order management (ingested 2026-06)

---
Total: N pages | Last full reindex: YYYY-MM-DD
```

## Cross-Referencing

Use `[[page-name]]` for wiki-internal links. The name must match the filename without `.md`.

```
[[order]]              → links to wiki/entities/order.md
[[clean-architecture]] → links to wiki/concepts/clean-architecture.md
```

## When to Use LLM Wiki vs Graphify

| Question type | Tool |
|--------------|------|
| "Why was this built?" / "What are the business rules?" | `/llm-wiki` |
| "How does this code work?" / "What depends on X?" | `/graphify query` |
| "What entities exist in this domain?" | `/llm-wiki` (entities) |
| "What's the dependency chain from A to B?" | `/graphify path "A" "B"` |
| "What ADRs exist for payment?" | `/llm-wiki` (concepts/sources) |
| "Show me all callers of this function" | `/graphify explain "functionName"` |
| Architecture decisions and rationale | `/llm-wiki` |
| Code structure and imports | `/graphify query` |

## Integration with NestJS Pipeline

When `/command-nestjs-triple-stack` runs:
- **Node 5 (Wiki Generation)**: runs `/llm-wiki ingest-module` for each changed module
- **Node 6 (Wiki Lint)**: validates all pages and cross-references
- The wiki persists in `llm-wiki-docs/` and is version-controlled

## Page Update Rules

1. Always update `## Last Updated` with date and change note
2. When adding new facts, cite the source file
3. When removing facts, check for broken `[[links]]` in other pages
4. Keep summaries under 200 characters
5. One entity/concept per page — split if a page exceeds ~200 lines

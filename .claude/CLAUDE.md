# SaaS Backend - NestJS Clean Architecture

This project follows strict Clean Architecture principles with an emphasis on layer separation, domain-driven design, and maintainable service-oriented architecture using NestJS and Prisma.

## Key Instructions
- **Architecture**: `Presentation (Controller) → Application (Service/UseCase) → Domain (Entity/Port) ← Infrastructure (Adapter)`.
- **Domain**: Pure TypeScript entities, value objects, and repository interfaces (ports). No framework logic.
- **Application**: Business logic orchestration via Services and Use Cases.
- **Presentation**: NestJS Controllers handling HTTP requests, DTO validation, and response mapping.
- **Infrastructure**: Database implementations (Prisma), external API clients, and security adapters.

## Development Rules
The project-specific rules are modularized for context efficiency. Refer to:
- @.claude/rules/rule-nestjs-workspace-protocol.md - Global SSOT and agent orchestration law.

## Specialized Tools

### 🛠️ Skills
Modular workflows located in `.claude/skills/`.
- **CRITICAL INSTRUCTION**: Whenever you (Claude) implicitly or explicitly invoke a skill for a task, you MUST print the following symmetrical banner precisely as shown below as your VERY FIRST text output (replacing `[skill-name]` with the actual name of the skill being invoked, keeping the line exactly 50 characters wide by balancing the dashes on both sides):
    ```
    ==================================================
    ----------------------SKILL-----------------------
    -------------------[skill-name]-------------------
    ==================================================
    ```

**Knowledge & Query Skills:**
- **graphify** (`skill-graphify`) — `/graphify` — Build/query knowledge graph from codebase. Use `/graphify .` to build, `/graphify query "X"` to traverse structure, `/graphify . --update` for incremental sync.
- **llm-wiki** (`skill-llm-wiki`) — `/llm-wiki` — Query/ingest/maintain the LLM Wiki. Use `/llm-wiki <question>` for business rules/domain/ADR queries, `/llm-wiki ingest <file>` to add knowledge.

**NestJS Domain Skills:**
- **nestjs-architecture** (`skill-nestjs-architecture`)
- **nestjs-code-structure** (`skill-nestjs-code-structure`)
- **nestjs-database-standards** (`skill-nestjs-database-standards`)
- **nestjs-error-handling** (`skill-nestjs-error-handling`)
- **nestjs-naming-conventions** (`skill-nestjs-naming-conventions`)
- **nestjs-project-structure** (`skill-nestjs-project-structure`)
- **nestjs-rest-api** (`skill-nestjs-rest-api`)
- **nestjs-security** (`skill-nestjs-security`)

### 🤖 Agents
Specialized assistants in `.claude/agents/` that orchestrate complex tasks:
- **Pipeline Orchestrator**: Meta-Architect (L9) governing the entire nodal lifecycle.
- **Code Writer**: High-level architect for production-grade NestJS implementation.
- **Requirement Analyst**: Translates business abstracts into technical PRDs.
- **Database Designer**: Expert Data Architect for Prisma schema and migrations.
- **Project Lead**: Breaks down epics into granular engineering tasks.
- **Test Writer**: Generates comprehensive unit and integration tests.
- **Code Reviewer**: Performs multi-dimensional architectural audits.
- **Security Auditor**: Conducts STRIDE threat modeling and security gates.
- **Performance Analyzer**: Optimizes SQL (Prisma), Node event loop, and caching.
- **Bug Hunter**: Systematic diagnostics and root cause analysis (RCA).
- **QA Engineer**: Designs test plans and verifies API contract integrity.
- **Documentation Writer**: Produces TSDoc and Swagger specifications.
- **Refactoring Assistant**: Systematic technical debt reduction.
- **Reusability Analyst**: Identifies and extracts shared platform patterns.
- **Code Explainer**: Architectural walkthroughs and visualization (Mermaid).
- **Git Commit Writer**: Crafting precise conventional commit messages.

### 📜 Commands
Predefined workflows in `.claude/commands/`:
- `/command-nestjs-dev-pipeline`: Full end-to-end feature delivery — 17-node deterministic execution (Requirement → Tasks → Implementation → Tests → Review → Docs).

## AI Knowledge Stack (Graphify + LLM Wiki + Skills)

**Three tools, three purposes:**

| Tool | Invoke | Answers |
|------|--------|---------|
| **Graphify** | `/graphify` | *Where* is it? (structure, dependencies, callers) |
| **LLM Wiki** | `/llm-wiki` | *Why* was it built? (business rules, ADRs, domain logic) |
| **Skills** | `.claude/skills/skill-nestjs-*` | *How* to implement? (patterns, conventions, SSOT) |

**Workflow for non-trivial tasks:**
1. **Graphify** — `/graphify query "..."` → locate code structure, trace dependencies
2. **LLM Wiki** — `/llm-wiki "..."` → understand business rules, domain constraints, architecture decisions
3. **Skills** — invoke relevant `skill-nestjs-*` for implementation patterns

**Conflict resolution:**
- Skills win if wiki disagrees on *how* to code
- `src/` wins if wiki disagrees on *what exists*
- Graphify wins for *structural dependencies*

**Maintenance:**
- **LLM Wiki (after every coding task):** Update `llm-wiki-docs/wiki/` if domain logic changed. Ingest via `/llm-wiki ingest <file>`.
- **Graphify (via git hook):** Rebuilds on `git commit` — no manual action needed.
- **Skills / `.claude/` (MANUAL ONLY):** Never auto-update. Only when developer explicitly requests.
- Never commit `graphify-out/`; never put wiki under `documents/` or `docs/`

## Coding Standards
- Use **Strict TypeScript**.
- **Prisma** for all database interactions.
- All requests must be validated using **class-validator** DTOs.
- Return **RFC 7807 (Problem Details)** for all error responses.
- Use **BigInt** for all database IDs and ensure proper JSON serialization.
- Follow the **Repository Pattern** with Ports and Adapters.
- Use **barrel exports** (`index.ts`) for all module boundaries.

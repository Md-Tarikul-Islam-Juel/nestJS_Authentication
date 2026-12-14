# Workspace Protocol — The Single Source of Truth (SSOT)

This protocol defines the strict management of the `.claude/workspaces/` directory. This directory is the **Primary Memory** of the agentic pipeline, serving as the immutable handoff point between specialized agents and the CEO.

## ⚠️ Core Directive: Artifacts > Chat
Context provided in the chat is volatile and prone to degradation. Context stored in `.claude/workspaces/` is persistent, structured, and takes absolute precedence.

1. **Read-Before-Respond**: You MUST scan `.claude/workspaces/` for any relevant feature artifacts before proposing a solution.
2. **Atomic Artifacts**: Every task must have a corresponding workspace folder (e.g., `.claude/workspaces/warehouse-crud/`).
3. **The LLM Handoff Standard**: Artifacts must be written in high-density, semantic Markdown optimized for LLM parsing (use Clear Headings, Mermaid Diagrams, and Data Tables).

---

## 📁 Workspace Anatomy (LLM-Optimized)

| Filename | Purpose | Primary Agent | LLM Prompt Optimization |
|----------|---------|---------------|-------------------------|
| `1-requirements.md`| Business Logic & ADRs | Requirement Analyst | High-density PRD with BDD scenarios. |
| `2-tasks.md` | Engineering Backlog | Project Lead | Dependency-aware checkbox matrix. |
| `3-test-report.md` | Verification Proofs | Test Writer | Coverage tables and assertion logs. |
| `4-review-audit.md`| Quality Gate Logs | Code Reviewer | Multi-dimensional audit scoring. |
| `5-qa-plan.md` | User Acceptance | QA Engineer | Step-by-step verification scripts. |
| `6-commit-summary.md`| Handover & History | Code Explainer | Narrative summary + Git conventional messages. |

---

## 🛠️ Mandatory Agent Initialization (Phase 0.0)

Every agent MUST execute this internal initialization before proceeding:

```bash
# 1. Search for an active workspace related to the task
find .claude/workspaces/ -maxdepth 1 -type d -mmin -60 | head -1

# 2. Ingest the most recent artifact (if found)
cat .claude/workspaces/[detected-workspace]/[relevant-artifact].md

# 3. Synchronize state
# (Check if 2-tasks.md exists and what is checked off)
```

## 📐 Formatting Standards for LLM Readiness

- **Strict Markdown**: Use GFM (GitHub Flavored Markdown).
- **No Ambiguity**: Instead of "Update the file," use "Modify `src/modules/auth/application/auth.service.ts`".
- **Visual Context**: Use Mermaid diagrams for state transitions and dependency trees.
- **Checkboxes**: Use `[ ]` and `[x]` for tasks and requirements.

---

## AI knowledge stack (non-trivial work)

1. **Graphify** — locate structure (`graphify-out/`, local only, gitignored)
2. **LLM Wiki** — `llm-wiki-docs/wiki/index.md` for domain *why* (`entities/`, `concepts/`)
3. **Skills** — `.claude/skills/skill-nestjs-*` for implementation *how*

Conflict: skill > wiki (how); `src/` > wiki (what exists); Graphify > wiki (dependencies).
Wiki schema: `llm-wiki-docs/SCHEMA.md`. No wiki files under `documents/` or `docs/`.
Use `/triple-stack` or see `llm-wiki-docs/raw/meta/implementation-guideline.md`.

---

## 🛑 Stop Conditions

1. **Inconsistency**: If `2-tasks.md` contradicts `1-requirements.md`, you MUST stop and perform a "Requirement Sync" before writing code.
2. **Missing Workspace**: If you are in a `/dev-pipeline` context and the environment variables/directory is missing, HALT and re-initialize Phase 0.

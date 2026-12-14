---
name: command-nestjs-dev-pipeline
description: Lightweight NestJS development pipeline — 17-node deterministic execution
metadata:
  type: workflow
---

# 🏗️ Nodal Development Pipeline (Zero Dark Zone)

**Governed by:** `@Pipeline Orchestrator` (Strategic Meta-Lead)

A deterministic, artifact-driven execution graph. Every agent acts as a single node in a closed-loop system. There are no dark zones; every failure state has an explicit redirection path.

**Trigger**: `/command-nestjs-dev-pipeline <requirement>`

> **Relationship to `/command-nestjs-triple-stack`**: This is the **lightweight** pipeline without knowledge pre-loading. Use `/command-nestjs-dev-pipeline` for straightforward tasks. Use `/command-nestjs-triple-stack` when you need Graphify + Wiki + Skills context before every decision.

---

## 🔗 Nodal Flow Matrix (The Source of Truth)

| Node | Agent | On Success (✅) | On Failure (❌) | Redirection Logic |
|------|-------|-----------------|------------------|-------------------|
| **0** | CEO | → Node 1 | -- | User Requirement Input |
| **1** | `@Requirement Analyst` | → Node 2 | ↩️ BACK TO CEO | Requirement Ambiguity |
| **2** | `@Database Designer` | → Node 3 | ↩️ Node 1 | Schema Inconsistency |
| **3** | `@Project Lead` | → Node 4 | ↩️ Node 1 | Dependency Blocker |
| **4** | `@Code Writer` | → Node 5 | ↩️ Node 3 | Implementation Gap |
| **5** | `@Reusability Analyst` | → Node 6 | ↩️ Node 4 | DRY Violation (Refactor) |
| **6** | `@Test Writer` | → Node 7 | ↩️ Node 1 | Spec/Test Mismatch |
| **7** | **Test Runner (CI)** | → Node 10 | ⤵️ Node 8 | Test Failure / Regression |
| **8** | `@Bug Hunter` | → Node 9 | -- | RCA Mandatory |
| **9** | `@Refactoring Assistant` | → Node 4 | -- | Debt Clear Needed |
| **10** | `@Code Reviewer` | → Node 11 | ⤵️ Node 8 | Architectural Violation |
| **11** | `@Security Auditor` | → Node 12 | ⤵️ Node 8 | Vulnerability Identified |
| **12** | `@Performance Analyzer` | → Node 13 | ⤵️ Node 4 | Optimization Required |
| **13** | `@QA Engineer` | → Node 14 | ↩️ Node 1 | AC Verification Gap |
| **14** | `@Documentation Writer` | → Node 15 | -- | Artifact Completion |
| **15** | `@Code Explainer` | → Node 16 | -- | Architecture Handover |
| **16** | `@Git Commit Writer` | → **REVIEW BY USER** | -- | Present message for manual commit |

---

## 📐 Node Specifications

### Phase 1: Strategic Analysis

#### NODE 0: ORCHESTRATION (Setup & State)
- **Agent**: `@Pipeline Orchestrator`
- **Action**:
  - Create the workspace directory `.claude/workspaces/[feature-name]/`.
  - Initialize the **Flight Recorder** `.claude/workspaces/[feature-name]/0-state.md`.
- **Status Mapping**: Transition to **Node 1**.

---

#### NODE 1: REQUIREMENT ANALYSIS
- **Agent**: `@Requirement Analyst`
- **Goal**: Translate business abstract into BDD scenarios.
- **Input**: CEO requirements.
- **Output**: `.claude/workspaces/[feature]/1-requirements.md`

---

#### NODE 2: DATABASE DESIGN
- **Agent**: `@Database Designer`
- **Goal**: Model the persistence layer (Prisma).
- **Input**: `1-requirements.md`.
- **Output**: Schema updates & migrations.

---

#### NODE 3: PROJECT PLANNING
- **Agent**: `@Project Lead`
- **Goal**: Shatter the PRD into ordered engineering tasks.
- **Input**: `1-requirements.md`.
- **Output**: `.claude/workspaces/[feature]/2-tasks.md`

---

### Phase 2: Tactical Implementation

#### NODE 4: CODE WRITER
- **Agent**: `@Code Writer`
- **Goal**: Deploy Clean Architecture logic.
- **Input**: `2-tasks.md`.
- **Output**: Production source code.

---

#### NODE 5: REUSABILITY AUDIT
- **Agent**: `@Reusability Analyst`
- **Goal**: Audit for DRY violations and platform abstractions.
- **Fail Path**: If duplication exists, return to **Node 4** for extraction.

---

### Phase 3: Validation & Self-Healing

#### NODE 6: TEST WRITER
- **Agent**: `@Test Writer`
- **Goal**: Generate Unit, Integration, and E2E suites.

---

#### NODE 7: TEST RUNNER
- **Action**: Execute `npm run test`.
- **Fail Path**: Move to **Node 8** for deep analysis.

---

#### NODE 8: BUG HUNTER (RCA)
- **Agent**: `@Bug Hunter`
- **Goal**: Root Cause Analysis (RCA).
- **Output**: `4-review-audit.md` (RCA Section).

---

#### NODE 9: REFACTORING
- **Agent**: `@Refactoring Assistant`
- **Goal**: Sanitize technical debt before the fix.
- **Action**: Return to **Node 4** with a clean slate.

---

### Phase 4: Production Gates

#### NODE 10: CODE REVIEW
- **Agent**: `@Code Reviewer`
- **Goal**: Layer sanctity & NestJS patterns.
- **Fail Path**: Any failure redirects back to **Node 8 (Bug Hunter)** for isolation.

---

#### NODE 11: SECURITY AUDIT
- **Agent**: `@Security Auditor`
- **Goal**: STRIDE / OWASP checks.
- **Fail Path**: Any failure redirects back to **Node 8 (Bug Hunter)** for isolation.

---

#### NODE 12: PERFORMANCE ANALYSIS
- **Agent**: `@Performance Analyzer`
- **Goal**: SQL & Event Loop optimization.
- **Fail Path**: Any failure redirects back to **Node 4** for optimization.

---

### Phase 5: Documentation & Delivery

#### NODE 13: QA ENGINEER
- **Agent**: `@QA Engineer`
- **Goal**: Manual test plan in `5-qa-plan.md`.

---

#### NODE 14: DOCUMENTATION WRITER
- **Agent**: `@Documentation Writer`
- **Goal**: Swagger & TSDoc updates.

---

#### NODE 15: CODE EXPLAINER
- **Agent**: `@Code Explainer`
- **Goal**: Final handoff summary in `6-commit-summary.md`.

---

#### NODE 16: GIT COMMIT WRITER
- **Agent**: `@Git Commit Writer`
- **Goal**: Generate conventional commit message only. Do NOT execute git commit — present the message to the user for manual review and commit.

---

## 🚀 Execution Logic

Simply invoke:
```
/command-nestjs-dev-pipeline <requirement>
```

The pipeline will then cycle through these nodes deterministically. If stuck in a loop (max 3 cycles per node), the system results in a **SYSTEM HALT** and escalates to the CEO.

---

## 🛡️ Loop Protection

If any node fails and cycles back more than **3 times**, the pipeline enters **SYSTEM HALT**:
1. Print the full RCA from Node 8
2. List all knowledge conflicts detected
3. Escalate to the developer with a clear summary of what's blocking progress
4. Do NOT continue until the developer provides direction

---

## 📋 Execution Checklist

Print this at the start of every `/command-nestjs-dev-pipeline` invocation:

```
╔══════════════════════════════════════════════════════════╗
║         🏗️ DEV PIPELINE — ACTIVATED                       ║
╠══════════════════════════════════════════════════════════╣
║  PIPELINE NODES                                          ║
║  [  ] N0:  Orchestrator — workspace + state              ║
║  [  ] N1:  Requirement Analyst — BDD scenarios           ║
║  [  ] N2:  Database Designer — schema + migrations       ║
║  [  ] N3:  Project Lead — task breakdown                 ║
║  [  ] N4:  Code Writer — implementation                  ║
║  [  ] N5:  Reusability Analyst — DRY audit               ║
║  [  ] N6:  Test Writer — test suites                     ║
║  [  ] N7:  Test Runner — npm run test                    ║
║  [  ] N8:  Bug Hunter — RCA (if needed)                  ║
║  [  ] N9:  Refactoring Assistant — debt clear             ║
║  [  ] N10: Code Reviewer — architecture audit            ║
║  [  ] N11: Security Auditor — STRIDE/OWASP               ║
║  [  ] N12: Performance Analyzer — optimization           ║
║  [  ] N13: QA Engineer — AC verification                 ║
║  [  ] N14: Documentation Writer — TSDoc + Swagger        ║
║  [  ] N15: Code Explainer — Mermaid walkthrough          ║
║  [  ] N16: Commit Message — present for manual commit    ║
╚══════════════════════════════════════════════════════════╝
```

Update each checkbox to `[✓]` as you complete each step.

---

## References

- Triple Stack (full knowledge pipeline): `.claude/skills/command-nestjs-triple-stack/SKILL.md`
- LLM Wiki: `.claude/skills/command-nestjs-use-llm-wiki/SKILL.md`
- Graphify: `/graphify .`
- Skills index: `.claude/skills/SKILL.md`
- Agents: `.claude/agents/agent-nestjs-*.md`
- Rules: `.claude/rules/rule-nestjs-workspace-protocol.md`

# NestJS Clean Architecture Law

This is the **Global Architectural Constitution** for the SaaS Backend. Every agent, every prompt, and every line of code must adhere to these absolute constraints.

## 👑 The Golden Hierarchy (Dependency Law)
Dependencies flow strictly **INWARD**:
`Presentation (Controllers) → Application (Services/UseCases) → Domain (Entities/Ports) ← Infrastructure (Prisma Adapters)`

1.  **The Domain is Sacred**: `src/domain/` MUST have zero dependencies on NestJS, Prisma, or any external library (except pure TS types).
2.  **Inversion of Control (IoC)**: High-level modules (Application) must not depend on low-level modules (Infrastructure). Both must depend on abstractions (Ports/Interfaces).
3.  **Port Location**: Interfaces for repositories/services MUST live in `src/domain/repositories/` or `src/domain/ports/`.

## 🛠️ Implementation Constraints
- **Validation**: All incoming requests MUST be validated via DTOs and `class-validator`.
- **Persistence**: No database logic outside of `src/infrastructure/repositories/`. Controllers and Services must NOT know Prisma exists.
- **Error Handling**: Use RFC 7807 (Problem Details).
- **Data Integrity**: Use BigInt for all Primary/Foreign keys.
- **Modularity**: One feature per Module. Use **Barrel Exports** (`index.ts`) for public API boundaries.

## 🚫 Forbidden Patterns (SEV-1 Violations)
- No `any` without documented architectural necessity.
- No direct persistence calls from Controllers or Use Cases.
- No circular dependencies (enforced by module boundaries).
- No business logic in Controllers.

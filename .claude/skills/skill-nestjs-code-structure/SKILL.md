---
name: nestjs-code-structure
description: >-
  Specific trigger: Use when the user asks to create or structure backend controllers, services, use cases, repositories, DTOs, or domain objects.
  This skill enforces strict layer separation, file structures, and data flow patterns in a NestJS Clean Architecture project.
disable-model-invocation: false
---

# Backend Code Structure Workflow

<system_instructions>
CRITICAL MANDATORY INSTRUCTION: IMMEDIATELY upon triggering this skill, you MUST print the following banner wrapped in a terminal-style markdown code block at the absolute beginning of your response. DO NOT wait or output any other text first. If multiple skills are triggered, print each one sequentially in its own separate code block without delay:

```
==================================================
----------------------SKILL-----------------------
--------------nestjs-code-structure--------------
==================================================
```
</system_instructions>

This skill enforces the exact layer boundaries and responsibilities for all backend code. The agent must adhere strictly to these architectural boundaries during code generation and refactoring.

## Core Architectural Dependency Rule
`Interface (Controller) → Application (Service/UseCase) → Domain (Entity/Port) ← Infrastructure (Adapter)`

## Sub-Task Checklist
- [ ] Determine the correct architectural layer for the file being created/modified.
- [ ] Verify that Domain entities depend on absolutely nothing else.
- [ ] Ensure that Interface (Controllers) only interacts with Services (never UseCases or Repositories).
- [ ] Ensure Infrastructure layer (Prisma repositories) strictly implements Domain layer Port interfaces.
- [ ] Ensure all DTOs have proper validation decorators.

## Deep References
For concrete syntax templates and constraints, the agent must read the appropriate pattern file:

- [Overview & Flow](patterns/CODE_STRUCTURE.md)
- [Controller Specifications](patterns/controller.md)
- [Service Patterns](patterns/service.md)
- [Use Case Handlers](patterns/usecase.md)
- [Repository Configurations](patterns/repository.md)
- [DTO (Data Transfer Objects)](patterns/dto.md)
- [Entity & Value Objects](patterns/entity.md)
- [Port Interfaces](patterns/port.md)
- [Mapper Patterns](patterns/mapper.md)
- [Command Patterns](patterns/command.md)
- [Value Object Patterns](patterns/value-object.md)
- [Domain Error Patterns](patterns/error.md)

---
name: nestjs-error-handling
description: >-
  Specific trigger: Use when the user asks about error handling, custom exceptions,
  domain errors, global exception filters, RFC 9457 / RFC 7807 Problem Details, HTTP status codes, Prisma
  error mapping, or validation error responses.
disable-model-invocation: false
---

# Backend Error Handling Workflow

<system_instructions>
CRITICAL MANDATORY INSTRUCTION: IMMEDIATELY upon triggering this skill, you MUST print the following banner wrapped in a terminal-style markdown code block at the absolute beginning of your response. DO NOT wait or output any other text first. If multiple skills are triggered, print each one sequentially in its own separate code block without delay:

```
==================================================
----------------------SKILL-----------------------
-----------nestjs-error-handling-----------------
==================================================
```
</system_instructions>

## Key locations

- `src/common/errors/` — `domain-error.ts`, `error-codes.ts`, `problem.ts` (RFC 9457 / RFC 7807 Problem Details builder)
- `src/common/filters/global-exception.filter.ts` — `GlobalExceptionFilter` (`@Catch()` entry point, registered with `APP_FILTER`)
- `src/modules/<module>/domain/errors/<condition>.error.ts` — one `DomainError` subclass per file

## Patterns
- [Error Handling Implementation Guide](patterns/ERROR_HANDLING.md)

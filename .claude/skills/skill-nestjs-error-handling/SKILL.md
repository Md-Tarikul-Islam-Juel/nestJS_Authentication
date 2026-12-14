---
name: nestjs-error-handling
description: >-
  Specific trigger: Use when the user asks about error handling, custom exceptions,
  domain errors, global exception filters, RFC 7807, HTTP status codes, Prisma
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

- `src/common/errors/` — `domain-error.ts`, `error-codes.ts`, `problem.ts` (RFC 7807 factory)
- `src/common/filters/global-exception.filter.ts` — `GlobalApiExceptionFilter` (`@Catch()` entry point)
- `src/common/response/` — response types and builders (no domain logic)

## Patterns
- [Error Handling Implementation Guide](patterns/ERROR_HANDLING.md)

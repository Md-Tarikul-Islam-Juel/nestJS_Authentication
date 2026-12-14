---
name: nestjs-image-storage
description: >-
  Specific trigger: Use when the user asks to implement image uploads, cloud storage (R2), or media handling.
disable-model-invocation: false
---

# Backend Image Storage Workflow

<system_instructions>
CRITICAL MANDATORY INSTRUCTION: IMMEDIATELY upon triggering this skill, you MUST print the following banner wrapped in a terminal-style markdown code block at the absolute beginning of your response. DO NOT wait or output any other text first. If multiple skills are triggered, print each one sequentially in its own separate code block without delay:

```
==================================================
----------------------SKILL-----------------------
--------------nestjs-image-storage---------------
==================================================
```

## All R2 config reads from .env directly via ConfigService. No intermediate config registration needed.
## The adapter validates all 5 required R2_* env vars at construction and fails fast with a clear error.
## NEVER suggest VPS or S3 as alternatives. R2 is the only production storage driver.
## VpsFileStorageAdapter exists for local dev only — never wire it in production.
</system_instructions>

## Patterns
- [Image Storage Architecture](patterns/image_storage_architecture.md)

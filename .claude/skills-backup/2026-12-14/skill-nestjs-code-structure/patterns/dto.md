---
name: dto
description: DTO patterns - request validation and response contracts for NestJS Clean Architecture
---

# DTO Pattern

DTOs are the HTTP contract. Request DTOs validate input at the boundary; response DTOs document the output.

## Location
- Request: `src/modules/{module}/interface/dto/request/{action}.request.dto.ts`
- Response: `src/modules/{module}/interface/dto/response/{resource}-response.dto.ts`
- Shared field groups: `interface/dto/auth-base.dto.ts` (`EmailDto`, `PasswordDto`, `NameDto`, `OtpDto`, `BaseResponseDto`)

## Request DTO

```typescript
// interface/dto/request/reset-password.request.dto.ts
export class ResetPasswordDto extends EmailDto {          // reuse shared field groups
  @ApiProperty({example: '123456', description: 'The six-digit OTP emailed by forget-password'})
  @Matches(/^\d{6}$/, {message: 'OTP must be a 6-digit number'})
  otp!: string;

  @ApiProperty({example: 'newPassword123', description: 'The new password'})
  @IsString()
  @IsNotEmpty({message: 'New password is required'})
  @PasswordValidation()                                   // password policy from config
  newPassword!: string;
}
```

A request DTO **structurally satisfies** its application input type (`ResetPasswordInput` in `application/types/auth-inputs.type.ts`), so the service accepts the DTO without importing interface code.

## Response DTO

```typescript
// interface/dto/response/auth-response.dto.ts
export class RefreshTokenSuccessResponseDto extends BaseResponseDto {   // {success, message}
  @ApiProperty({description: 'Tokens object containing access and refresh tokens', type: Tokens})
  tokens!: Tokens;
}
```

## Best Practices

1. **Validate every field** - class-validator on each property; strings get `@IsString()` and a length limit (`@MaxLength` or the password policy).
2. **Global pipe** - `GlobalValidationPipe` runs with `whitelist` + `forbidNonWhitelisted`, so unknown fields are rejected.
3. **Document everything** - `@ApiProperty({example, description})` on every field, request and response.
4. **Old vs new password** - Only the *new* password goes through `@PasswordValidation()`; the current password is just `@IsNotEmpty()` + `@MaxLength(128)`.
5. **Response DTOs** - Extend `BaseResponseDto` for `/auth/*` (`{success, message, ...}`); never include secrets, hashes or internal fields.
6. **IDs** - Numeric in this module today; BigInt IDs must be serialized as `string`.

## Do's and Don'ts

| Do                                            | Don't                                         |
| --------------------------------------------- | --------------------------------------------- |
| ✅ Reuse `EmailDto` / `OtpDto` field groups   | ❌ Copy the same validators into every DTO    |
| ✅ Keep DTOs in `interface/`                  | ❌ Import DTO classes into use cases          |
| ✅ Type the service with input interfaces     | ❌ Put business rules in validators           |
| ✅ Document every success and error type      | ❌ Return Prisma rows or entities as responses |

import {ApiProperty, ApiPropertyOptional} from '@nestjs/swagger';
import type {OtpSentView, RegisterView, SessionView, SignInView, TokensView, UserView} from '../../../application/types/auth-views.type';

// Response DTOs implement the application view types (built by UserMapper); they exist for Swagger.

export class UserResponseDto implements UserView {
  @ApiProperty({example: '694455946444804097', description: 'Snowflake id (decimal string)'})
  id!: string;

  @ApiProperty({example: 'user@example.com'})
  email!: string;

  @ApiProperty({example: 'John'})
  firstName!: string;

  @ApiProperty({example: 'Doe'})
  lastName!: string;

  @ApiProperty({example: '2026-01-01T00:00:00.000Z', description: 'ISO-8601 UTC'})
  createdAt!: string;
}

export class TokensResponseDto implements TokensView {
  @ApiProperty({example: 'eyJhbGciOiJIUzI1NiIs...', description: 'Short-lived access token'})
  accessToken!: string;

  @ApiProperty({example: 'eyJhbGciOiJIUzI1NiIs...', description: 'Refresh token (single use, rotated on refresh)'})
  refreshToken!: string;
}

export class SessionResponseDto implements SessionView {
  @ApiProperty({type: UserResponseDto})
  user!: UserResponseDto;

  @ApiProperty({type: TokensResponseDto})
  tokens!: TokensResponseDto;
}

export class MfaChallengeDto {
  @ApiProperty({example: true})
  required!: true;

  @ApiProperty({example: 'email'})
  type!: 'email';

  @ApiProperty({example: 5, description: 'Minutes until the emailed OTP expires'})
  otpExpiresInMinutes!: number;
}

export class SignInResponseDto implements SignInView {
  @ApiProperty({type: UserResponseDto})
  user!: UserResponseDto;

  @ApiPropertyOptional({type: TokensResponseDto, description: 'Present when a session was opened'})
  tokens?: TokensResponseDto;

  @ApiPropertyOptional({type: MfaChallengeDto, description: 'Present for MFA users: finish with verify-otp'})
  mfa?: MfaChallengeDto;
}

export class RegisterResponseDto implements RegisterView {
  @ApiProperty({type: UserResponseDto})
  user!: UserResponseDto;

  @ApiProperty({example: 5, description: 'Minutes until the emailed OTP expires'})
  otpExpiresInMinutes!: number;
}

export class OtpSentResponseDto implements OtpSentView {
  @ApiProperty({example: 5, description: 'Minutes until the emailed OTP expires'})
  otpExpiresInMinutes!: number;
}

export class CsrfTokenResponseDto {
  @ApiProperty({example: 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6'})
  csrfToken!: string;

  @ApiProperty({example: 3600, description: 'Token expiry time in seconds'})
  expiresIn!: number;
}

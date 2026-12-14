import { ApiProperty } from '@nestjs/swagger';
import { Matches } from 'class-validator';
import { EmailDto } from '../auth-base.dto';

export class VerificationDto extends EmailDto {
  @ApiProperty({ example: '123456', description: 'A six-digit OTP (One-Time Password)' })
  @Matches(/^\d{6}$/, { message: 'OTP must be a 6-digit number' })
  otp!: string;
}

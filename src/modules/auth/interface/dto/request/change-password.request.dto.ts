import { ApiProperty } from '@nestjs/swagger';
import { IsNotEmpty, IsOptional, IsString } from 'class-validator';
import { PasswordValidation } from '../../validators/password.decorator';

export class ChangePasswordDto {
  @ApiProperty({ example: 'oldPassword123', description: 'The old password (if changing)' })
  @IsString()
  @IsOptional()
  @PasswordValidation()
  oldPassword?: string;

  @ApiProperty({ example: 'newPassword123', description: 'The new password' })
  @IsString()
  @IsNotEmpty({ message: 'New password is required' })
  @PasswordValidation()
  newPassword!: string;
}

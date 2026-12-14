import {ApiProperty} from '@nestjs/swagger';
import {IsNotEmpty, IsString, MaxLength} from 'class-validator';
import {PasswordValidation} from '../../validators/password.decorator';

export class ChangePasswordDto {
  // Not checked against the password policy: an old password set under an older policy must still work
  @ApiProperty({example: 'oldPassword123', description: 'The current password'})
  @IsString()
  @IsNotEmpty({message: 'Current password is required'})
  @MaxLength(128)
  oldPassword!: string;

  @ApiProperty({example: 'newPassword123', description: 'The new password'})
  @IsString()
  @IsNotEmpty({message: 'New password is required'})
  @PasswordValidation()
  newPassword!: string;
}

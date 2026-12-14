import {ApiProperty} from '@nestjs/swagger';
import {IsNotEmpty, IsString, Matches} from 'class-validator';
import {EmailDto} from '../auth-base.dto';
import {PasswordValidation} from '../../validators/password.decorator';

export class ResetPasswordDto extends EmailDto {
  @ApiProperty({example: '123456', description: 'The six-digit OTP emailed by forget-password'})
  @Matches(/^\d{6}$/, {message: 'OTP must be a 6-digit number'})
  otp!: string;

  @ApiProperty({example: 'newPassword123', description: 'The new password'})
  @IsString()
  @IsNotEmpty({message: 'New password is required'})
  @PasswordValidation()
  newPassword!: string;
}

import { ApiProperty } from '@nestjs/swagger';
import { IsBoolean, IsOptional, IsString } from 'class-validator';
import { PasswordValidation } from '../../validators/password.decorator';
import { EmailDto } from '../auth-base.dto';

export class SignupDto extends EmailDto {
  @ApiProperty({ example: 'password', description: 'The password for the account' })
  @PasswordValidation()
  password!: string;

  @ApiProperty({ example: 'John', description: 'The first name of the user', required: false })
  @IsString()
  @IsOptional()
  firstName?: string;

  @ApiProperty({ example: 'Doe', description: 'The last name of the user', required: false })
  @IsString()
  @IsOptional()
  lastName?: string;

  @ApiProperty({ example: false, description: 'Enable MFA for the account', required: false, default: false })
  @IsBoolean()
  @IsOptional()
  mfaEnabled?: boolean;
}

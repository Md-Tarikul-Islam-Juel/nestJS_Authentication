import { ApiProperty } from '@nestjs/swagger';
import { IsNotEmpty, IsString } from 'class-validator';
import { EmailDto } from '../auth-base.dto';

export class SigninDto extends EmailDto {
  @ApiProperty({ example: 'password', description: 'The password for the account' })
  @IsString()
  @IsNotEmpty({ message: 'Password is required' })
  password!: string;
}

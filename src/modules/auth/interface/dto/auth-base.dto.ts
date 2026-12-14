import {ApiProperty} from '@nestjs/swagger';
import {IsEmail, IsNotEmpty, IsOptional, IsString, Matches, MaxLength} from 'class-validator';

export class EmailDto {
  @ApiProperty({example: 'user@example.com', description: 'The email of the user'})
  @IsEmail({}, {message: 'Email must be a valid email address'})
  @IsNotEmpty({message: 'Email is required'})
  @MaxLength(254)
  email!: string;
}

export class PasswordDto {
  @ApiProperty({example: 'password', description: 'The password for the account'})
  @IsString()
  @IsNotEmpty({message: 'Password is required'})
  @MaxLength(128)
  password!: string;
}

export class NameDto {
  @ApiProperty({example: 'John', description: 'The first name of the user', required: false})
  @IsString()
  @IsOptional()
  @MaxLength(50)
  firstName?: string;

  @ApiProperty({example: 'Doe', description: 'The last name of the user', required: false})
  @IsString()
  @IsOptional()
  @MaxLength(50)
  lastName?: string;
}

export class OtpDto {
  @ApiProperty({
    example: '123456',
    description: 'A six-digit OTP (One-Time Password)'
  })
  @Matches(/^\d{6}$/, {
    message: 'OTP must be a 6-digit number'
  })
  otp!: string;
}

import {ApiProperty, ApiPropertyOptional} from '@nestjs/swagger';

export class ProblemFieldErrorDto {
  @ApiPropertyOptional({example: 'email', description: 'Request field the error refers to'})
  field?: string;

  @ApiProperty({example: 'Email must be a valid email address'})
  message!: string;
}

/** RFC 9457 Problem Details — the body of every error response (`application/problem+json`). */
export class ProblemDetailsDto {
  @ApiProperty({example: 'https://api.example.com/problems/invalid-credentials', description: 'URI identifying the problem type'})
  type!: string;

  @ApiProperty({example: 'Unauthorized', description: 'Short summary of the problem type'})
  title!: string;

  @ApiProperty({example: 401, description: 'HTTP status code'})
  status!: number;

  @ApiProperty({example: 'Invalid credentials', description: 'Explanation of this occurrence'})
  detail!: string;

  @ApiProperty({example: '/v1/auth/signin', description: 'Request path'})
  instance!: string;

  @ApiProperty({example: 'INVALID_CREDENTIALS', description: 'Machine-readable error code'})
  code!: string;

  @ApiProperty({example: '4bf92f35-77b3-4da6-a3ce-929d0e0e4736', description: 'Correlates with server logs (X-Request-Id)'})
  traceId!: string;

  @ApiPropertyOptional({type: [ProblemFieldErrorDto], description: 'Per-field validation errors (400 only)'})
  errors?: ProblemFieldErrorDto[];
}

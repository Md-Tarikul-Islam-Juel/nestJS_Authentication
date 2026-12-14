import {BadRequestException, ValidationPipe as NestValidationPipe, type ValidationError, type ValidationPipeOptions} from '@nestjs/common';
import type {ProblemFieldError} from '@common/errors/problem';

/** Flatten class-validator errors (incl. nested DTOs) into `{field, message}` pairs. */
export function flattenValidationErrors(errors: ValidationError[], parent = ''): ProblemFieldError[] {
  return errors.flatMap(error => {
    const field = parent ? `${parent}.${error.property}` : error.property;
    const own = Object.values(error.constraints ?? {}).map(message => ({field, message}));
    return [...own, ...flattenValidationErrors(error.children ?? [], field)];
  });
}

export const validationPipeOptions: ValidationPipeOptions = {
  whitelist: true,
  forbidNonWhitelisted: true,
  transform: true,
  // No enableImplicitConversion: it turns the string "false" into true. Use @Type(() => Number) where needed.
  exceptionFactory: errors => new BadRequestException({message: 'Validation failed', errors: flattenValidationErrors(errors)})
};

export const GlobalValidationPipe = new NestValidationPipe(validationPipeOptions);

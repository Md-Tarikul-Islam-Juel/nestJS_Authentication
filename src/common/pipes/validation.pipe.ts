import {ValidationPipe as NestValidationPipe, type ValidationPipeOptions} from '@nestjs/common';

export const validationPipeOptions: ValidationPipeOptions = {
  whitelist: true,
  forbidNonWhitelisted: true,
  transform: true,
  transformOptions: {
    enableImplicitConversion: true
  }
};

export const GlobalValidationPipe = new NestValidationPipe(validationPipeOptions);

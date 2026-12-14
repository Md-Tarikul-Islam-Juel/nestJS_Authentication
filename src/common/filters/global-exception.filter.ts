import {type ArgumentsHost, BadRequestException, Catch, type ExceptionFilter, HttpException, HttpStatus, Injectable} from '@nestjs/common';
import {ThrottlerException} from '@nestjs/throttler';
import {Prisma} from '@prisma/client';
import type {Request, Response} from 'express';
import {DomainError} from '../errors/domain-error';
import {ERROR_CODES} from '../errors/error-codes';
import {buildProblem, PROBLEM_CONTENT_TYPE, type ProblemFieldError} from '../errors/problem';
import {LoggerService} from '../observability/logger/logger.service';

interface Classified {
  status: number;
  code: string;
  title: string;
  detail: string;
  errors?: ProblemFieldError[];
}

const TITLES: Record<number, string> = {
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  409: 'Conflict',
  413: 'Payload Too Large',
  415: 'Unsupported Media Type',
  422: 'Unprocessable Content',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  503: 'Service Unavailable'
};

const CODES_BY_STATUS: Record<number, string> = {
  400: ERROR_CODES.VALIDATION_FAILED,
  401: ERROR_CODES.UNAUTHORIZED,
  403: ERROR_CODES.FORBIDDEN,
  404: ERROR_CODES.NOT_FOUND,
  409: ERROR_CODES.CONFLICT,
  413: ERROR_CODES.PAYLOAD_TOO_LARGE,
  415: ERROR_CODES.UNSUPPORTED_MEDIA_TYPE,
  429: ERROR_CODES.RATE_LIMITED,
  503: ERROR_CODES.SERVICE_UNAVAILABLE
};

/**
 * Single global exception filter: every error becomes an RFC 9457 Problem Details response
 * (`application/problem+json`) on every route.
 */
@Catch()
@Injectable()
export class GlobalExceptionFilter implements ExceptionFilter {
  constructor(private readonly logger: LoggerService) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<Request>();

    if (response.headersSent) {
      this.logger.warn('Response already sent, cannot write error', 'GlobalExceptionFilter', undefined, {path: request.originalUrl});
      return;
    }

    const classified = this.classify(exception);
    const traceId = this.traceIdOf(request);
    const body = buildProblem({...classified, instance: request.originalUrl, traceId});

    this.log(exception, classified, request, traceId);

    response.status(classified.status).type(PROBLEM_CONTENT_TYPE).send(JSON.stringify(body));
  }

  private classify(exception: unknown): Classified {
    if (exception instanceof DomainError) {
      return {status: exception.statusCode, code: exception.code, title: this.titleFor(exception.statusCode), detail: exception.message};
    }
    if (exception instanceof Prisma.PrismaClientKnownRequestError) {
      return this.fromPrisma(exception);
    }
    if (exception instanceof Prisma.PrismaClientInitializationError) {
      return this.make(HttpStatus.SERVICE_UNAVAILABLE, ERROR_CODES.SERVICE_UNAVAILABLE, 'Database is unavailable');
    }
    if (exception instanceof Prisma.PrismaClientValidationError) {
      // A malformed query is a server bug: request input is validated by DTOs before it reaches Prisma
      return this.make(HttpStatus.INTERNAL_SERVER_ERROR, ERROR_CODES.INTERNAL_ERROR, 'An unexpected error occurred');
    }
    if (exception instanceof BadRequestException) {
      return this.fromBadRequest(exception);
    }
    if (exception instanceof ThrottlerException) {
      return this.make(HttpStatus.TOO_MANY_REQUESTS, ERROR_CODES.RATE_LIMITED, 'Rate limit exceeded');
    }
    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      return this.make(status, CODES_BY_STATUS[status] ?? ERROR_CODES.INTERNAL_ERROR, this.httpDetail(exception));
    }
    return this.make(HttpStatus.INTERNAL_SERVER_ERROR, ERROR_CODES.INTERNAL_ERROR, 'An unexpected error occurred');
  }

  private fromBadRequest(exception: BadRequestException): Classified {
    const res = exception.getResponse();
    const payload = typeof res === 'object' && res !== null ? (res as {message?: unknown; errors?: unknown}) : {message: res};

    // Structured errors from the global ValidationPipe exceptionFactory
    if (Array.isArray(payload.errors)) {
      return {...this.make(400, ERROR_CODES.VALIDATION_FAILED, 'Validation failed'), errors: payload.errors as ProblemFieldError[]};
    }
    // Plain BadRequestException (or Nest's default validation message array)
    const messages = Array.isArray(payload.message) ? payload.message : [payload.message];
    const errors = messages.filter((m): m is string => typeof m === 'string').map(message => ({message}));
    return {...this.make(400, ERROR_CODES.VALIDATION_FAILED, errors.length === 1 ? errors[0].message : 'Bad request'), errors};
  }

  private fromPrisma(exception: Prisma.PrismaClientKnownRequestError): Classified {
    switch (exception.code) {
      case 'P2002':
        return this.make(409, ERROR_CODES.CONFLICT, 'Resource already exists');
      case 'P2025':
        return this.make(404, ERROR_CODES.NOT_FOUND, 'Resource not found');
      case 'P2003':
      case 'P2014':
        return this.make(409, ERROR_CODES.CONFLICT, 'Related resource conflict');
      case 'P2000':
        return this.make(400, ERROR_CODES.VALIDATION_FAILED, 'Value too long');
      case 'P2034':
        return this.make(409, ERROR_CODES.WRITE_CONFLICT, 'Concurrent update, please retry');
      case 'P2024':
        return this.make(503, ERROR_CODES.SERVICE_UNAVAILABLE, 'Database is busy');
      default:
        return this.make(500, ERROR_CODES.DATABASE_ERROR, 'Database operation failed');
    }
  }

  private httpDetail(exception: HttpException): string {
    const res = exception.getResponse();
    if (typeof res === 'string') return res;
    const message = (res as {message?: unknown}).message;
    if (typeof message === 'string') return message;
    if (Array.isArray(message)) return message.filter(m => typeof m === 'string').join(', ');
    return exception.message;
  }

  private make(status: number, code: string, detail: string): Classified {
    return {status, code, title: this.titleFor(status), detail};
  }

  private titleFor(status: number): string {
    return TITLES[status] ?? (status >= 500 ? 'Internal Server Error' : 'Error');
  }

  private traceIdOf(request: Request): string {
    const header = request.headers['x-request-id'];
    return (Array.isArray(header) ? header[0] : header) ?? 'unknown';
  }

  private log(exception: unknown, c: Classified, request: Request, traceId: string): void {
    const message = `${request.method} ${request.originalUrl} → ${c.status} ${c.code}`;
    const details = {traceId, code: c.code, status: c.status};
    if (c.status >= 500) {
      this.logger.error(message, 'GlobalExceptionFilter', exception instanceof Error ? exception.stack : String(exception), details);
    } else {
      this.logger.warn(message, 'GlobalExceptionFilter', undefined, details);
    }
  }
}

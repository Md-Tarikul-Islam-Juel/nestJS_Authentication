import {ConfigService} from '@nestjs/config';
import {NestFactory} from '@nestjs/core';
import {DocumentBuilder, SwaggerModule} from '@nestjs/swagger';
import {useContainer} from 'class-validator';
import type {NextFunction, Request, Response} from 'express';
import {AppModule} from './app.module';
import {ProblemDetailsFilter} from '@common/filters/problem-details.filter';
import {GlobalValidationPipe} from '@common/pipes/validation.pipe';
import {createVersioningConfig, createVersioningOptions} from '@common/version/versioning.config';
import {LoggerService} from '@common/observability/logger/logger.service';
import {createCorsOptions} from '@common/security/cors';
import {securityHeadersMiddleware} from '@common/security/helmet';
import {createAdaptiveRateLimiter} from '@common/security/rate-limiter';
import {RedisService} from '@platform/redis/redis.service';

async function bootstrap() {
  const app = await NestFactory.create(AppModule, {abortOnError: false});

  // Configure class-validator to use NestJS DI container
  // This allows custom validators (like PasswordValidator) to inject dependencies
  useContainer(app.select(AppModule), {fallbackOnErrors: true});

  const configService = app.get(ConfigService);
  const logger = app.get(LoggerService);

  // Handle unhandled promise rejections to ensure errors don't hang
  process.on('unhandledRejection', (reason: unknown) => {
    logger.error('Unhandled Promise Rejection', 'bootstrap()', reason instanceof Error ? reason.stack : undefined, {
      reason: reason instanceof Error ? reason.message : String(reason)
    });
  });

  const redisService = app.get(RedisService);

  app.enableCors(createCorsOptions(configService, logger));
  securityHeadersMiddleware.forEach(middleware => app.use(middleware));

  // Enable API versioning
  const versioningConfig = createVersioningConfig(configService);
  const versioningOptions = createVersioningOptions(versioningConfig);
  if (versioningOptions) {
    app.enableVersioning(versioningOptions);
    logger.info(`API versioning enabled: ${versioningConfig.type} (default: ${versioningConfig.defaultVersion})`, 'bootstrap()');
  }

  // Strict limiter for auth endpoints. Matched on the full path so it also covers
  // URI-versioned routes (`/v1/auth/...`); `app.use('/auth', ...)` would only match unversioned paths.
  const authRateLimiter = createAdaptiveRateLimiter(redisService, logger, {
    keyPrefix: 'rate-limit:auth',
    windowMs: 60_000,
    maxRequests: 30,
    blockDurationMs: 15 * 60_000,
    blockResponseMessage: 'Too many authentication attempts. Please try again later.'
  });
  const AUTH_PATH = /^\/(v\d+\/)?auth(\/|$)/;
  app.use((req: Request, res: Response, next: NextFunction) => (AUTH_PATH.test(req.path) ? authRateLimiter(req, res, next) : next()));

  // Register global exception filter - MUST be before useGlobalPipes
  app.useGlobalFilters(new ProblemDetailsFilter(logger));

  app.useGlobalPipes(GlobalValidationPipe);

  // Swagger configuration with versioning support
  const swaggerConfig = new DocumentBuilder()
    .setTitle('Authentication Boilerplate')
    .setDescription('NestJS Authentication API with Clean Architecture')
    .setVersion('1.0')
    .addTag('auth')
    .addTag('users')
    .addBearerAuth();

  // Add API version info if versioning is enabled
  if (versioningConfig.enabled) {
    swaggerConfig.addServer(`/v${versioningConfig.defaultVersion}`, `API Version ${versioningConfig.defaultVersion}`);
  }

  const config = swaggerConfig.build();
  const document = SwaggerModule.createDocument(app, config);
  SwaggerModule.setup('api', app, document);

  const port = configService.get('PORT') || 3000;
  await app.listen(port);
  logger.info(`Application is running on: http://localhost:${port}`, 'bootstrap()');
}

void bootstrap();

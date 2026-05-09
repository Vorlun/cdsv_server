import {
  BadRequestException,
  Logger,
  ValidationPipe,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { NextFunction, Request, Response } from 'express';
import { WINSTON_MODULE_NEST_PROVIDER } from 'nest-winston';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { AppModule } from './app.module';
import { GlobalExceptionFilter } from './common/filters/global-exception.filter';
import { ResponseInterceptor } from './common/interceptors/response.interceptor';
import { PrismaService } from './prisma/prisma.service';

/** Critical env vars that must be present in production. */
const REQUIRED_PRODUCTION_VARS = [
  'DATABASE_URL',
  'JWT_SECRET',
  'AES_KEY_HEX',
] as const;

function validateEnv(logger: Logger): void {
  const nodeEnv = process.env.NODE_ENV ?? 'development';
  if (nodeEnv !== 'production') return;

  const missing = REQUIRED_PRODUCTION_VARS.filter((key) => !process.env[key]);
  if (missing.length > 0) {
    logger.error(
      `[BOOT] Missing required environment variables for production: ${missing.join(', ')}`,
    );
    logger.error('[BOOT] Copy .env.example to .env and fill in all required values.');
    process.exit(1);
  }

  const jwtSecret = process.env.JWT_SECRET ?? '';
  if (jwtSecret.length < 32) {
    logger.error('[BOOT] JWT_SECRET is too short — must be at least 32 characters.');
    process.exit(1);
  }

  const aesKey = process.env.AES_KEY_HEX ?? '';
  if (!/^[0-9a-fA-F]{64}$/.test(aesKey)) {
    logger.error('[BOOT] AES_KEY_HEX must be exactly 64 hexadecimal characters (32 bytes).');
    process.exit(1);
  }
}

async function bootstrap(): Promise<void> {
  const bootstrapLogger = new Logger('Bootstrap');
  validateEnv(bootstrapLogger);

  const app = await NestFactory.create(AppModule, { bufferLogs: true });
  const config = app.get(ConfigService);
  const nodeEnv = config.get<string>('NODE_ENV', 'development');
  const corsOrigins = String(config.get<string>('CORS_ORIGINS', 'http://localhost:5173'))
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);

  app.setGlobalPrefix('api/v1');
  app.enableCors({
    origin: (origin: string | undefined, callback: (error: Error | null, allow?: boolean) => void) => {
      const isLocalDevOrigin =
        nodeEnv !== 'production' &&
        typeof origin === 'string' &&
        /^(https?:\/\/)(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
      const isAllowedConfiguredOrigin =
        typeof origin === 'string' && corsOrigins.includes(origin);
      if (!origin || isAllowedConfiguredOrigin || isLocalDevOrigin) {
        callback(null, true);
        return;
      }
      bootstrapLogger.warn(`[CORS] blocked origin: ${origin}`);
      callback(null, false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type', 'Accept'],
  });
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    res.setHeader('X-XSS-Protection', '0');
    if (req.secure) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });
  app.useLogger(app.get(WINSTON_MODULE_NEST_PROVIDER));
  app.useGlobalFilters(new GlobalExceptionFilter());
  app.useGlobalInterceptors(new ResponseInterceptor());
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      transform: true,
      forbidNonWhitelisted: true,
      exceptionFactory: (errors) => {
        return new BadRequestException({
          statusCode: 400,
          message: 'Validation failed',
          errors: errors.map((error) => ({
            field: error.property,
            constraints: error.constraints,
          })),
        });
      },
    }),
  );

  const swaggerConfig = new DocumentBuilder()
    .setTitle('SOC API')
    .setDescription('Security Operations Center API')
    .setVersion('1.0')
    .addBearerAuth()
    .build();
  const swaggerDocument = SwaggerModule.createDocument(app, swaggerConfig);
  SwaggerModule.setup('docs', app, swaggerDocument);
  bootstrapLogger.log('[BOOT] Swagger initialized');
  bootstrapLogger.log('[BOOT] Auth module ready');
  const jwtSecret = config.get<string>('JWT_SECRET', 'dev-secret');
  if (jwtSecret === 'dev-secret') {
    bootstrapLogger.warn(
      '[BOOT] JWT initialized with dev-secret; set JWT_SECRET in env for production',
    );
  } else {
    bootstrapLogger.log('[BOOT] JWT initialized');
  }

  const prisma = app.get(PrismaService);
  await prisma.enableShutdownHooks(app);

  const port = config.get<number>('PORT', 3000);
  await app.listen(port, '0.0.0.0');
  const url = await app.getUrl();
  bootstrapLogger.log(`[BOOT] API listening on ${url} (port ${port})`);
  bootstrapLogger.log(`[BOOT] Dashboard routes ready: ${url}/api/v1/dashboard/overview`);
  bootstrapLogger.log(`[BOOT] Upload telemetry route ready: ${url}/api/v1/dashboard/upload-telemetry`);
  bootstrapLogger.log(`[BOOT] SOAR snapshot ready: ${url}/api/v1/soar/snapshot`);
  bootstrapLogger.log(`[BOOT] AI monitoring ready: ${url}/api/v1/ai/overview`);
  bootstrapLogger.log(`[BOOT] SOC analytics ready: ${url}/api/v1/analytics/overview`);
}

void bootstrap().catch((error) => {
  const logger = new Logger('Bootstrap');
  const message = error instanceof Error ? error.message : 'unknown error';
  const stack = error instanceof Error ? error.stack : undefined;
  console.error(`[BOOT] Fatal startup failure: ${message}`);
  if (stack) {
    console.error(stack);
  }
  logger.error(
    `[BOOT] Fatal startup failure: ${message}`,
    stack,
  );
  process.exitCode = 1;
});

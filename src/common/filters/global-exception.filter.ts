import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { Request, Response } from 'express';
import { MulterError } from 'multer';
import { Prisma } from '@prisma/client';

@Catch()
export class GlobalExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger(GlobalExceptionFilter.name);

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<Request>();

    const status = this.resolveStatus(exception);
    const message = this.resolveMessage(exception);
    const code = this.resolveCode(exception);
    const diagnostics = this.resolveDiagnostics(exception);
    const safeBody = this.sanitizeBody(request.body);
    const stack =
      exception instanceof Error ? exception.stack || 'no-stack' : 'no-stack';
    this.logger.error(
      `[ERR] ${request.method} ${request.url} status=${status} message="${message}" body=${JSON.stringify(
        safeBody,
      )} diagnostics=${JSON.stringify(diagnostics)}`,
      stack,
    );

    response.status(status).json({
      success: false,
      timestamp: new Date().toISOString(),
      path: request.url,
      message,
      statusCode: status,
      code,
    });
  }

  private resolveStatus(exception: unknown): number {
    if (exception instanceof MulterError) {
      return HttpStatus.UNPROCESSABLE_ENTITY;
    }
    if (exception instanceof Prisma.PrismaClientKnownRequestError) {
      // P2022 = missing column; treat as service unavailable (migrations pending)
      if (exception.code === 'P2022') return HttpStatus.SERVICE_UNAVAILABLE;
      return HttpStatus.BAD_REQUEST;
    }
    if (exception instanceof Prisma.PrismaClientValidationError) {
      return HttpStatus.BAD_REQUEST;
    }
    if (exception instanceof Error &&
        exception.message.toLowerCase().includes('database schema mismatch')) {
      return HttpStatus.SERVICE_UNAVAILABLE;
    }
    if (exception instanceof HttpException) {
      return exception.getStatus();
    }
    return HttpStatus.INTERNAL_SERVER_ERROR;
  }

  private resolveMessage(exception: unknown): string {
    if (exception instanceof Prisma.PrismaClientKnownRequestError) {
      if (exception.code === 'P2022') {
        // Surface actionable message without leaking internal column names
        return 'Database schema is out of date — pending migration. Contact the administrator.';
      }
      return 'Database operation failed';
    }
    if (exception instanceof Prisma.PrismaClientValidationError) {
      return 'Database query validation failed';
    }
    if (exception instanceof HttpException) {
      const payload = exception.getResponse();
      if (typeof payload === 'string') return payload;
      const value = (payload as { message?: unknown }).message;
      if (Array.isArray(value)) return value.join('; ');
      if (typeof value === 'string') return value;
    }
    if (exception instanceof Error && exception.message) {
      if (exception.message.toLowerCase().includes('database schema mismatch')) {
        return 'Database schema is out of date — run: npx prisma migrate deploy';
      }
      return exception.message;
    }
    return 'Internal server error';
  }

  private resolveCode(exception: unknown): string {
    if (exception instanceof Prisma.PrismaClientKnownRequestError) {
      if (exception.code === 'P2022') return 'DB_SCHEMA_ERROR';
      return `PRISMA_${exception.code}`;
    }
    if (exception instanceof Prisma.PrismaClientValidationError) {
      return 'DB_QUERY_VALIDATION_ERROR';
    }
    if (exception instanceof HttpException) {
      return 'HTTP_ERROR';
    }
    if (
      exception instanceof Error &&
      exception.message.toLowerCase().includes('database schema mismatch')
    ) {
      return 'DB_SCHEMA_ERROR';
    }
    return 'INTERNAL_ERROR';
  }

  private resolveDiagnostics(exception: unknown): Record<string, unknown> {
    if (exception instanceof Prisma.PrismaClientKnownRequestError) {
      return {
        type: 'prisma-known',
        code: exception.code,
        meta: exception.meta ?? null,
      };
    }
    if (exception instanceof Prisma.PrismaClientValidationError) {
      return { type: 'prisma-validation' };
    }
    if (exception instanceof Error) {
      return { type: exception.name };
    }
    return { type: 'unknown' };
  }

  private sanitizeBody(
    body: unknown,
  ): Record<string, unknown> | string | number | boolean | null {
    if (body == null) return null;
    if (typeof body !== 'object') return body as string | number | boolean;
    const redacted = { ...(body as Record<string, unknown>) };
    for (const key of Object.keys(redacted)) {
      if (
        ['password', 'newPassword', 'currentPassword', 'refreshToken'].includes(
          key,
        )
      ) {
        redacted[key] = '***redacted***';
      }
    }
    return redacted;
  }
}

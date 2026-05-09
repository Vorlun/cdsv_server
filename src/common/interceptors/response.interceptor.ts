import {
  CallHandler,
  ExecutionContext,
  Injectable,
  NestInterceptor,
  StreamableFile,
} from '@nestjs/common';
import { Request } from 'express';
import { Observable } from 'rxjs';
import { map } from 'rxjs/operators';

type ApiSuccess<T> = {
  success: true;
  message: string;
  data: T;
  path: string;
  timestamp: string;
};

@Injectable()
export class ResponseInterceptor<T>
  implements NestInterceptor<T, ApiSuccess<T>>
{
  intercept(
    context: ExecutionContext,
    next: CallHandler,
  ): Observable<ApiSuccess<T>> {
    const request = context.switchToHttp().getRequest<Request>();
    return next.handle().pipe(
      map((data: T) => {
        if (data instanceof StreamableFile) {
          return data as unknown as ApiSuccess<T>;
        }
        return {
          success: true,
          message: this.resolveMessage(request.method, request.url, data),
          data,
          path: request.url,
          timestamp: new Date().toISOString(),
        };
      }),
    );
  }

  private resolveMessage(method: string, path: string, data: unknown): string {
    if (typeof data === 'object' && data && 'message' in (data as object)) {
      const msg = String((data as { message?: unknown }).message ?? '').trim();
      if (msg) return msg;
    }
    if (method === 'POST' && path.includes('/auth/register')) {
      return 'User registered successfully';
    }
    if (method === 'POST' && path.includes('/auth/login')) {
      return 'Authentication successful';
    }
    return 'Request completed successfully';
  }
}

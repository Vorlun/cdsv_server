import { Injectable, Logger, NestMiddleware } from '@nestjs/common';
import { NextFunction, Request, Response } from 'express';

type RequestWithUser = Request & { user?: { userId?: string; email?: string } };

@Injectable()
export class RequestLoggerMiddleware implements NestMiddleware {
  private readonly logger = new Logger('HTTP');

  use(req: Request, res: Response, next: NextFunction): void {
    const started = Date.now();
    const request = req as RequestWithUser;
    const { method, originalUrl } = request;
    const clientIp = request.ip || request.socket.remoteAddress || 'unknown-ip';
    const userAgent = request.get('user-agent') || 'unknown-agent';
    this.logger.log(`[REQ] ${method} ${originalUrl} ip=${clientIp} ua="${userAgent}"`);

    res.on('finish', () => {
      const durationMs = Date.now() - started;
      const principal =
        request.user?.userId || request.user?.email || 'anonymous';
      this.logger.log(
        `[RES] ${res.statusCode} ${method} ${originalUrl} (${durationMs}ms) user=${principal} ip=${clientIp}`,
      );
    });

    next();
  }
}

import { Injectable, Logger } from '@nestjs/common';
import { Subject } from 'rxjs';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';

export type TelemetrySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface TelemetryEventPayload {
  id: string;
  userId?: string;
  type: string;
  severity: TelemetrySeverity;
  source: string;
  message: string;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

@Injectable()
export class TelemetryService {
  private readonly logger = new Logger(TelemetryService.name);
  private readonly events$ = new Subject<TelemetryEventPayload>();

  constructor(private readonly prisma: PrismaService) {}

  stream() {
    return this.events$.asObservable();
  }

  async publish(input: Omit<TelemetryEventPayload, 'id' | 'createdAt'>) {
    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      return this.publishSynthetic(input);
    }

    try {
      const persisted = await this.prisma.securityEvent.create({
        data: {
          userId: input.userId,
          eventType: input.type,
          severity: input.severity,
          source: input.source,
          message: input.message,
          metadata: (input.metadata as Prisma.InputJsonValue | undefined) ?? undefined,
        },
      });

      const payload: TelemetryEventPayload = {
        id: persisted.id,
        userId: persisted.userId ?? undefined,
        type: persisted.eventType,
        severity: (persisted.severity as TelemetrySeverity) ?? 'info',
        source: persisted.source,
        message: persisted.message,
        metadata:
          persisted.metadata && typeof persisted.metadata === 'object'
            ? (persisted.metadata as Record<string, unknown>)
            : undefined,
        createdAt: persisted.createdAt.toISOString(),
      };
      this.events$.next(payload);
      return payload;
    } catch (error) {
      this.logger.warn(
        `Persisting telemetry event failed; publishing in-memory event: ${
          error instanceof Error ? error.message : 'unknown error'
        }`,
      );
      return this.publishSynthetic(input);
    }
  }

  publishSynthetic(input: Omit<TelemetryEventPayload, 'id' | 'createdAt'>) {
    const payload: TelemetryEventPayload = {
      id: `synthetic-${Date.now()}-${Math.round(Math.random() * 9999)}`,
      userId: input.userId,
      type: input.type,
      severity: input.severity,
      source: input.source,
      message: input.message,
      metadata: input.metadata,
      createdAt: new Date().toISOString(),
    };
    this.events$.next(payload);
    return payload;
  }
}


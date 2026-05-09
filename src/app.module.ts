import {
  MiddlewareConsumer,
  Module,
  NestModule,
  RequestMethod,
  UnprocessableEntityException,
} from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { APP_GUARD } from '@nestjs/core';
import { ThrottlerGuard, ThrottlerModule } from '@nestjs/throttler';
import { WinstonModule } from 'nest-winston';
import { format, transports } from 'winston';
import { AuthModule } from './modules/auth/auth.module';
import { AdminModule } from './modules/admin/admin.module';
import { AiMonitoringModule } from './modules/ai-monitoring/ai-monitoring.module';
import { SocAnalyticsModule } from './modules/analytics/soc-analytics.module';
import { SiemLogsModule } from './modules/siem-logs/siem-logs.module';
import { DashboardModule } from './modules/dashboard/dashboard.module';
import { FilesModule } from './modules/files/files.module';
import { SecurityModule } from './modules/security/security.module';
import { SessionsModule } from './modules/sessions/sessions.module';
import { SoarModule } from './modules/soar/soar.module';
import { SettingsModule } from './modules/settings/settings.module';
import { UploadModule } from './modules/upload/upload.module';
import { TelemetryModule } from './modules/telemetry/telemetry.module';
import { UsersModule } from './modules/users/users.module';
import { PrismaModule } from './prisma/prisma.module';
import { RequestLoggerMiddleware } from './common/middleware/request-logger.middleware';
import { GovernanceModule } from './modules/governance/governance.module';

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      validate: (env: Record<string, unknown>) => {
        const port = Number(env.PORT ?? 3000);
        if (!Number.isInteger(port) || port <= 0 || port > 65535) {
          throw new UnprocessableEntityException('PORT must be a valid TCP port');
        }
        const uploadRateLimit = Number(env.UPLOAD_RATE_LIMIT ?? 12);
        const uploadRateTtl = Number(env.UPLOAD_RATE_TTL ?? 60);
        if (!Number.isFinite(uploadRateLimit) || uploadRateLimit <= 0) {
          throw new UnprocessableEntityException(
            'UPLOAD_RATE_LIMIT must be a positive number',
          );
        }
        if (!Number.isFinite(uploadRateTtl) || uploadRateTtl <= 0) {
          throw new UnprocessableEntityException(
            'UPLOAD_RATE_TTL must be a positive number',
          );
        }
        if (!String(env.JWT_SECRET ?? '').trim()) {
          env.JWT_SECRET = 'dev-secret';
        }
        return env;
      },
    }),
    ThrottlerModule.forRootAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService) => [
        {
          ttl: config.get<number>('UPLOAD_RATE_TTL', 60) * 1000,
          limit: config.get<number>('UPLOAD_RATE_LIMIT', 12),
        },
      ],
    }),
    WinstonModule.forRoot({
      level: 'info',
      format: format.combine(format.timestamp(), format.json()),
      transports: [new transports.Console()],
    }),
    PrismaModule,
    AuthModule,
    AdminModule,
    UsersModule,
    DashboardModule,
    UploadModule,
    FilesModule,
    SecurityModule,
    SessionsModule,
    SettingsModule,
    TelemetryModule,
    SoarModule,
    AiMonitoringModule,
    SocAnalyticsModule,
    SiemLogsModule,
    GovernanceModule,
  ],
  providers: [
    {
      provide: APP_GUARD,
      useClass: ThrottlerGuard,
    },
  ],
})
export class AppModule implements NestModule {
  configure(consumer: MiddlewareConsumer): void {
    consumer.apply(RequestLoggerMiddleware).forRoutes({
      path: '*path',
      method: RequestMethod.ALL,
    });
  }
}

import { Module } from '@nestjs/common';
import { AuthModule } from '../auth/auth.module';
import { PrismaModule } from '../../prisma/prisma.module';
import { TelemetryGateway } from './telemetry.gateway';
import { TelemetryService } from './telemetry.service';
import { AnomalyDetectionService } from './anomaly-detection.service';
import { InfrastructureMonitoringService } from './infrastructure-monitoring.service';

@Module({
  imports: [AuthModule, PrismaModule],
  providers: [
    TelemetryGateway,
    TelemetryService,
    AnomalyDetectionService,
    InfrastructureMonitoringService,
  ],
  exports: [TelemetryService, AnomalyDetectionService, InfrastructureMonitoringService],
})
export class TelemetryModule {}


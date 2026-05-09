import { Module } from '@nestjs/common';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { AuthModule } from '../auth/auth.module';
import { PrismaModule } from '../../prisma/prisma.module';
import { AiMonitoringController } from './ai-monitoring.controller';
import { AiMonitoringService } from './ai-monitoring.service';

@Module({
  imports: [AuthModule, PrismaModule],
  controllers: [AiMonitoringController],
  providers: [AiMonitoringService, JwtAuthGuard, RolesGuard],
})
export class AiMonitoringModule {}

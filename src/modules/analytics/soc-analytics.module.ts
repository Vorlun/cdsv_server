import { Module } from '@nestjs/common';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { AuthModule } from '../auth/auth.module';
import { PrismaModule } from '../../prisma/prisma.module';
import { SocAnalyticsController } from './soc-analytics.controller';
import { SocAnalyticsService } from './soc-analytics.service';

@Module({
  imports: [AuthModule, PrismaModule],
  controllers: [SocAnalyticsController],
  providers: [SocAnalyticsService, JwtAuthGuard, RolesGuard],
})
export class SocAnalyticsModule {}

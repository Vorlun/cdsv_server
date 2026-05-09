import { Controller, Get, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { DashboardService } from './dashboard.service';

@ApiTags('Dashboard')
@ApiBearerAuth()
@Controller('dashboard')
@UseGuards(JwtAuthGuard)
export class DashboardController {
  constructor(private readonly dashboardService: DashboardService) {}

  @Get('overview')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Dashboard overview telemetry' })
  async getOverview(@CurrentUser() user: { userId: string }) {
    return this.dashboardService.overview(user.userId);
  }

  @Get('activity')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'SIEM activity timeline' })
  async getActivity(
    @CurrentUser() user: { userId: string },
    @Query('severity') severity?: string,
    @Query('search') search?: string,
    @Query('page') page?: string,
    @Query('pageSize') pageSize?: string,
  ) {
    return this.dashboardService.activity(user.userId, {
      severity,
      search,
      page: page ? Number(page) : undefined,
      pageSize: pageSize ? Number(pageSize) : undefined,
    });
  }

  @Get('health-metrics')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Infrastructure health telemetry' })
  async getHealthMetrics(@CurrentUser() user: { userId: string }) {
    return this.dashboardService.healthMetrics(user.userId);
  }

  @Get('section-metrics')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Infrastructure/analytics/initialization section metrics' })
  async getSectionMetrics(@CurrentUser() user: { userId: string }) {
    return this.dashboardService.sectionMetrics(user.userId);
  }

  @Get('upload-telemetry')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Realtime upload telemetry buckets' })
  async getUploadTelemetry(@CurrentUser() user: { userId: string }) {
    return this.dashboardService.uploadTelemetry(user.userId);
  }
}


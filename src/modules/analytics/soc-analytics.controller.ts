import { Controller, Get, Param, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { Roles } from '../../common/decorators/roles.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { SocAnalyticsService } from './soc-analytics.service';

@ApiTags('SOC Analytics')
@ApiBearerAuth()
@Controller('analytics')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class SocAnalyticsController {
  constructor(private readonly analytics: SocAnalyticsService) {}

  @Get('overview')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  overview() {
    return this.analytics.overview();
  }

  @Get('users')
  @SkipThrottle()
  users(@Query('limit') limit?: string) {
    return this.analytics.usersLeaderboard(limit ? Number(limit) : undefined);
  }

  @Get('user/:id')
  @SkipThrottle()
  userDetail(@Param('id') id: string) {
    return this.analytics.userForensic(id);
  }

  @Get('threats')
  @SkipThrottle()
  threats() {
    return this.analytics.threatsSlice();
  }

  @Get('uploads')
  @SkipThrottle()
  uploads() {
    return this.analytics.uploadsSeries();
  }

  @Get('system')
  @SkipThrottle()
  system() {
    return this.analytics.systemMetrics();
  }

  @Get('telemetry')
  @SkipThrottle()
  telemetry() {
    return this.analytics.telemetrySlice();
  }

  @Get('ai')
  @SkipThrottle()
  ai() {
    return this.analytics.aiSlice();
  }

  @Get('feed')
  @SkipThrottle()
  feed(@Query('limit') limit?: string) {
    return this.analytics.analyticsFeed(limit ? Number(limit) : undefined);
  }

  @Get('trends')
  @SkipThrottle()
  trends() {
    return this.analytics.trendsForensic();
  }

  @Get('registration-auth')
  @SkipThrottle()
  registrationAuth() {
    return this.analytics.usersRegistrationAnalytics();
  }

  @Get('security-series')
  @SkipThrottle()
  securitySeries() {
    return this.analytics.securityThreatDualSeries();
  }

  @Get('file-types')
  @SkipThrottle()
  fileTypes() {
    return this.analytics.fileTypeForensic();
  }
}

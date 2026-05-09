import { Controller, Get, Param, Post, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { Roles } from '../../common/decorators/roles.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { SocSecurityOpsService } from './soc-security-ops.service';

@ApiTags('SOC Security')
@ApiBearerAuth()
@Controller('security')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class SecurityOpsController {
  constructor(private readonly ops: SocSecurityOpsService) {}

  @Get('overview')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  overview() {
    return this.ops.getOverview();
  }

  @Get('auth-metrics')
  @SkipThrottle()
  authMetrics() {
    return this.ops.getAuthMetrics();
  }

  @Get('encryption')
  @SkipThrottle()
  encryption() {
    return this.ops.getEncryption();
  }

  @Get('controls')
  @SkipThrottle()
  controls() {
    return this.ops.getControls();
  }

  @Get('events')
  @SkipThrottle()
  events(@Query('limit') limit?: string) {
    const n = limit ? Number(limit) : 40;
    return this.ops.getEvents(Number.isFinite(n) ? n : 40);
  }

  @Get('control/:id')
  @SkipThrottle()
  controlDetail(@Param('id') id: string) {
    return this.ops.getControlDetail(id);
  }

  @Post('control/:id/refresh')
  @SkipThrottle()
  refreshControl(@Param('id') id: string) {
    return this.ops.refreshControl(id);
  }
}

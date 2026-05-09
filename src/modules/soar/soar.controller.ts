import { Body, Controller, Get, Post, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { Roles } from '../../common/decorators/roles.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { SoarActionDto } from './dto/soar-action.dto';
import { SoarService } from './soar.service';

@ApiTags('SOAR')
@ApiBearerAuth()
@Controller('soar')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class SoarController {
  constructor(private readonly soar: SoarService) {}

  @Get('snapshot')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Full SOAR aggregation snapshot' })
  snapshot() {
    return this.soar.getSnapshot();
  }

  @Get('incidents')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  incidents() {
    return this.soar.getIncidents();
  }

  @Get('feed')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  feed() {
    return this.soar.getFeed();
  }

  @Get('campaigns')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  campaigns() {
    return this.soar.getCampaigns();
  }

  @Get('timeline')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  timeline() {
    return this.soar.getTimeline();
  }

  @Get('geography')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  geography() {
    return this.soar.getGeography();
  }

  @Get('playbooks')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  playbooks() {
    return this.soar.getPlaybooks();
  }

  @Get('metrics')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  metrics() {
    return this.soar.getMetrics();
  }

  @Post('action')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  async action(@Body() body: SoarActionDto) {
    await this.soar.applyAction({
      incidentId: body.incidentId,
      action: body.action,
      actor: body.actor,
      assigneeEmail: body.assigneeEmail,
    });
    const snapshot = await this.soar.getSnapshot();
    return { ok: true as const, snapshot };
  }
}

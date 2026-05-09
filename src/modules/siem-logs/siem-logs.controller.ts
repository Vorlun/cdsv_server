import {
  Body,
  Controller,
  Get,
  Param,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { Roles } from '../../common/decorators/roles.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import {
  LogAnalystActionDto,
  LogsExportDto,
  LogsFeedQueryDto,
  LogsFilterBodyDto,
  LogsReplayDto,
  LogsSearchQueryDto,
  LogsStreamQueryDto,
} from './dto/siem-logs.dto';
import { SiemLogsService } from './siem-logs.service';

@ApiTags('SIEM Logs')
@ApiBearerAuth()
@Controller('logs')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class SiemLogsController {
  constructor(private readonly siem: SiemLogsService) {}

  @Get('feed')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Merged platform audit corpus' })
  feed(@Query() q: LogsFeedQueryDto) {
    return this.siem.getFeed({
      limit: q.limit ? Number(q.limit) : undefined,
      hours: q.hours ? Number(q.hours) : undefined,
    });
  }

  @Get('overview')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'SIEM KPIs + chart payloads (24h)' })
  overview() {
    return this.siem.getOverview();
  }

  @Get('metrics')
  @SkipThrottle()
  metrics() {
    return this.siem.getMetrics();
  }

  @Get('disposition')
  @SkipThrottle()
  disposition() {
    return this.siem.getDisposition();
  }

  @Get('geography')
  @SkipThrottle()
  geography() {
    return this.siem.getGeography();
  }

  @Get('blocked-sources')
  @SkipThrottle()
  blockedSources() {
    return this.siem.getBlockedSources();
  }

  @Get('retention')
  @SkipThrottle()
  retention() {
    return this.siem.getRetention();
  }

  @Get('search')
  @SkipThrottle()
  search(@Query() q: LogsSearchQueryDto) {
    return this.siem.search(q.q, q.limit);
  }

  @Get('stream')
  @SkipThrottle()
  stream(@Query() q: LogsStreamQueryDto) {
    return this.siem.streamSince(q.since);
  }

  @Get('event/:id')
  @SkipThrottle()
  eventDetail(@Param('id') id: string) {
    return this.siem.getEventDetail(id);
  }

  @Post('filter')
  @SkipThrottle()
  async filter(@Body() body: LogsFilterBodyDto) {
    const items = await this.siem.filterExport(body.criteria);
    return { items };
  }

  @Post('export')
  @SkipThrottle()
  export(
    @Body() body: LogsExportDto,
    @CurrentUser() user: { userId: string },
  ) {
    return this.siem.recordBulkExportAck(user.userId, body);
  }

  @Post('replay')
  @SkipThrottle()
  replay(@Body() body: LogsReplayDto, @CurrentUser() user: { userId: string }) {
    return this.siem.recordAnalystAction({
      actorUserId: user.userId,
      type: 'replay_window',
      logId: `replay-${Date.now()}`,
      actor: body.actor ?? user.userId,
      detail: `Replay requested · window=${body.window ?? 'default'}`,
    });
  }

  @Get('analyst-actions')
  @SkipThrottle()
  analystActions() {
    return this.siem.listAnalystActions().then((items) => ({ items }));
  }

  @Post('action')
  @SkipThrottle()
  logAction(
    @Body() body: LogAnalystActionDto,
    @CurrentUser() user: { userId: string },
  ) {
    return this.siem.recordAnalystAction({
      actorUserId: user.userId,
      type: body.type,
      logId: body.logId,
      actor: body.actor,
      socRole: body.socRole,
      targetIp: body.targetIp,
      detail: body.detail,
    });
  }
}

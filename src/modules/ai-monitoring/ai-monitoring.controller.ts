import { Body, Controller, Get, Param, Post, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { Roles } from '../../common/decorators/roles.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { AiMonitoringService } from './ai-monitoring.service';

class AiModelActionDto {
  actor?: string;
}

@ApiTags('AI Monitoring')
@ApiBearerAuth()
@Controller('ai')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class AiMonitoringController {
  constructor(private readonly ai: AiMonitoringService) {}

  @Get('overview')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  overview() {
    return this.ai.overview();
  }

  @Get('models')
  @SkipThrottle()
  models() {
    return this.ai.models();
  }

  @Get('models/:id')
  @SkipThrottle()
  modelDetail(@Param('id') id: string) {
    return this.ai.modelDetail(id);
  }

  @Get('detections')
  @SkipThrottle()
  detections(@Query('limit') limit?: string) {
    return this.ai.detections(limit ? Number(limit) : undefined);
  }

  @Get('activity')
  @SkipThrottle()
  activity() {
    return this.ai.activity();
  }

  @Get('classification')
  @SkipThrottle()
  classification() {
    return this.ai.classification();
  }

  @Get('performance')
  @SkipThrottle()
  performance() {
    return this.ai.performance();
  }

  @Get('feed')
  @SkipThrottle()
  feed(@Query('limit') limit?: string) {
    return this.ai.feed(limit ? Number(limit) : undefined);
  }

  @Post('models/:id/retrain')
  @SkipThrottle()
  @ApiResponse({ status: 200 })
  retrain(@Param('id') id: string, @Body() body: AiModelActionDto) {
    return this.ai.modelRetrain(id, body?.actor);
  }

  @Post('models/:id/restart')
  @SkipThrottle()
  restart(@Param('id') id: string, @Body() body: AiModelActionDto) {
    return this.ai.modelRestart(id, body?.actor);
  }

  @Post('models/:id/rollback')
  @SkipThrottle()
  rollback(@Param('id') id: string, @Body() body: AiModelActionDto) {
    return this.ai.modelRollback(id, body?.actor);
  }
}

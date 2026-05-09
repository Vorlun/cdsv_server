import { Body, Controller, Post, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { Roles } from '../../common/decorators/roles.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { PrismaService } from '../../prisma/prisma.service';
import { LogsExportDto } from './dto/siem-logs.dto';

@ApiTags('Exports')
@ApiBearerAuth()
@Controller('exports')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class ExportAckController {
  constructor(private readonly prisma: PrismaService) {}

  @Post('logs')
  @SkipThrottle()
  async ack(
    @Body() body: LogsExportDto,
    @CurrentUser() user: { userId: string },
  ) {
    const rows = Array.isArray(body.rows) ? body.rows : [];
    await this.prisma.adminAuditLog.create({
      data: {
        actorUserId: user.userId,
        actorEmail: body.actor ?? undefined,
        action: 'siem_csv_export_ack',
        metadata: {
          facet: body.facet,
          format: body.format,
          rowCount: rows.length,
          socRole: body.socRole,
        } as object,
      },
    });
    return { ok: true };
  }
}

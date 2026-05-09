import {
  Body,
  Controller,
  Delete,
  Get,
  Header,
  Param,
  Post,
  Query,
  Res,
  StreamableFile,
  UseGuards,
} from '@nestjs/common';
import type { Response } from 'express';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { Roles } from '../../common/decorators/roles.decorator';
import { AdminService } from './admin.service';
import { FilesService } from '../files/files.service';

@ApiTags('Uploads')
@ApiBearerAuth()
@Controller('uploads')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class UploadsController {
  constructor(
    private readonly adminService: AdminService,
    private readonly filesService: FilesService,
  ) {}

  @Get()
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Forensic upload catalogue (admin)' })
  list(
    @Query('search') search?: string,
    @Query('page') page?: string,
    @Query('pageSize') pageSize?: string,
    @Query('threatLevel') threatLevel?: string,
    @Query('status') status?: string,
    @Query('dateFrom') dateFrom?: string,
    @Query('dateTo') dateTo?: string,
    @Query('ownerEmail') ownerEmail?: string,
    @Query('encryptedOnly') encryptedOnly?: string,
    @Query('suspiciousOnly') suspiciousOnly?: string,
    @Query('sort') sort?: string,
    @Query('sortDir') sortDir?: string,
  ) {
    return this.adminService.getFiles({
      search,
      page: page ? Number(page) : 1,
      pageSize: pageSize ? Number(pageSize) : 20,
      threatLevel,
      status,
      dateFrom,
      dateTo,
      ownerEmail,
      encryptedOnly,
      suspiciousOnly,
      sort,
      sortDir,
    });
  }

  /** Static path — must precede `:id` so it is not treated as a file id. */
  @Get('security')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Upload security lab feed (ingest POP)' })
  uploadSecurityFeed() {
    return this.adminService.getUploadSecurityLabFeed();
  }

  @Post('security/simulate')
  @SkipThrottle()
  uploadSecuritySimulate(@Body() body: Record<string, unknown>) {
    return this.adminService.uploadSecurityLabSimulate(body ?? {});
  }

  @Post('security/action')
  @SkipThrottle()
  uploadSecurityAction(@Body() body: Record<string, unknown>) {
    return this.adminService.uploadSecurityLabAction(body ?? {});
  }

  @Get(':id/timeline')
  @SkipThrottle()
  timeline(@Param('id') id: string) {
    return this.adminService.getUploadTimeline(id);
  }

  @Get(':id/analysis')
  @SkipThrottle()
  analysis(@Param('id') id: string) {
    return this.adminService.getUploadAnalysis(id);
  }

  @Get(':id/export')
  @SkipThrottle()
  @Header('Content-Type', 'application/json')
  exportBundle(@Param('id') id: string) {
    return this.adminService.exportUploadForensicJson(id);
  }

  @Get(':id/download')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Download decrypted forensic copy' })
  async download(
    @Param('id') id: string,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.filesService.adminDownloadById(id);
    res.set({
      'Content-Type': result.mimeType,
      'Content-Disposition': `attachment; filename="${encodeURIComponent(result.filename)}"`,
    });
    return new StreamableFile(result.buffer);
  }

  @Post(':id/rescan')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Queue rescan + run integrity pipeline' })
  async rescan(@Param('id') id: string) {
    await this.adminService.queueUploadRescan(id);
    const userId = await this.adminService.getUploadOwnerUserId(id);
    await this.filesService.verifyIntegrity(userId, id);
    return { ok: true, rescannedAt: new Date().toISOString() };
  }

  @Post(':id/quarantine')
  @SkipThrottle()
  quarantine(@Param('id') id: string, @Body() body?: { reason?: string }) {
    return this.adminService.adminQuarantineUpload(id, body?.reason);
  }

  @Delete(':id')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Delete vault object' })
  remove(@Param('id') id: string) {
    return this.filesService.adminDeleteById(id);
  }

  @Get(':id')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Forensic detail bundle' })
  detail(@Param('id') id: string) {
    return this.adminService.getUploadForensicDetail(id);
  }
}

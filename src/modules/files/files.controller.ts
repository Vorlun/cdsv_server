import {
  Controller,
  Delete,
  Get,
  Header,
  NotFoundException,
  Param,
  Post,
  Query,
  Res,
  StreamableFile,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { FilesService } from './files.service';
import type { Response } from 'express';

@ApiTags('Files')
@ApiBearerAuth()
@Controller('files')
@UseGuards(JwtAuthGuard)
export class FilesController {
  constructor(private readonly filesService: FilesService) {}

  @Get()
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'List files' })
  async listFiles(
    @CurrentUser() user: { userId: string },
    @Query('wrapped') wrapped?: string,
    @Query('search') search?: string,
    @Query('risk') risk?: string,
    @Query('trust') trust?: string,
    @Query('status') status?: string,
    @Query('sort') sort?: string,
    @Query('page') page?: string,
    @Query('pageSize') pageSize?: string,
  ) {
    const result = await this.filesService.list(user.userId, {
      search,
      risk,
      trust,
      status,
      sort,
      page: page ? Number(page) : undefined,
      pageSize: pageSize ? Number(pageSize) : undefined,
    });
    if (wrapped === 'true') {
      return result;
    }
    return result.files;
  }

  @Get(':id')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Get file details by id' })
  @ApiResponse({ status: 404, description: 'File not found' })
  async getFileById(
    @CurrentUser() user: { userId: string },
    @Param('id') id: string,
  ) {
    const file = await this.filesService.getById(user.userId, id);
    if (!file) {
      throw new NotFoundException('File not found');
    }
    return file;
  }

  @Post(':id/verify')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Verify file integrity' })
  async verifyIntegrity(
    @CurrentUser() user: { userId: string },
    @Param('id') id: string,
  ) {
    return this.filesService.verifyIntegrity(user.userId, id);
  }

  @Get(':id/download')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Download secure file copy' })
  async downloadFile(
    @CurrentUser() user: { userId: string },
    @Param('id') id: string,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.filesService.getDownload(user.userId, id);
    res.set({
      'Content-Type': result.mimeType,
      'Content-Disposition': `attachment; filename="${encodeURIComponent(result.filename)}"`,
    });
    return new StreamableFile(result.buffer);
  }

  @Get(':id/metadata')
  @SkipThrottle()
  @Header('Content-Type', 'application/json')
  @ApiResponse({ status: 200, description: 'Export forensic metadata' })
  async exportMetadata(
    @CurrentUser() user: { userId: string },
    @Param('id') id: string,
  ) {
    return this.filesService.metadataReport(user.userId, id);
  }

  @Delete(':id')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Delete secure object' })
  async deleteFile(
    @CurrentUser() user: { userId: string },
    @Param('id') id: string,
  ) {
    return this.filesService.deleteObject(user.userId, id);
  }
}

@ApiTags('Vault')
@ApiBearerAuth()
@Controller('vault')
@UseGuards(JwtAuthGuard)
export class VaultController {
  constructor(private readonly filesService: FilesService) {}

  @Post(':id/verify')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Verify vault object integrity' })
  async verifyVaultObject(
    @CurrentUser() user: { userId: string },
    @Param('id') id: string,
  ) {
    return this.filesService.verifyIntegrity(user.userId, id);
  }
}

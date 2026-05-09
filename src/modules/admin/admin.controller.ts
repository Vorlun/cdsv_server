import { Controller, Get, Query, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { Roles } from '../../common/decorators/roles.decorator';
import { AdminService } from './admin.service';

@ApiTags('Admin')
@ApiBearerAuth()
@Controller('admin')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class AdminController {
  constructor(private readonly adminService: AdminService) {}

  @Get('stats')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Admin platform statistics' })
  getStats() {
    return this.adminService.getStats();
  }

  @Get('dashboard/overview')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Admin dashboard full overview from real DB' })
  getDashboardOverview() {
    return this.adminService.getDashboardOverview();
  }

  @Get('files')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'All uploaded files with owner info' })
  getFiles(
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

  @Get('analytics')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Platform analytics time-series data' })
  getAnalytics() {
    return this.adminService.getAnalytics();
  }

  @Get('logs')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Aggregated system logs' })
  getLogs(
    @Query('search') search?: string,
    @Query('page') page?: string,
    @Query('pageSize') pageSize?: string,
    @Query('type') type?: string,
    @Query('severity') severity?: string,
  ) {
    return this.adminService.getLogs({
      search,
      page: page ? Number(page) : 1,
      pageSize: pageSize ? Number(pageSize) : 50,
      type,
      severity,
    });
  }

  @Get('health')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'System health status' })
  getHealth() {
    return this.adminService.getHealth();
  }
}

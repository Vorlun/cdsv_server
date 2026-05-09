import { Controller, Get, UseGuards } from '@nestjs/common';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { SkipThrottle } from '@nestjs/throttler';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { SecurityService } from './security.service';

@ApiTags('Security')
@ApiBearerAuth()
@Controller()
@UseGuards(JwtAuthGuard)
export class SecurityController {
  constructor(private readonly securityService: SecurityService) {}

  @Get('security-status')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Security posture status' })
  getSecurityStatus(@CurrentUser() user: { userId: string }) {
    return this.securityService.getControlPlaneStatus(user.userId);
  }

  @Get('security/logs')
  @SkipThrottle()
  @ApiResponse({ status: 200, description: 'Security audit logs' })
  getSecurityLogs(@CurrentUser() user: { userId: string }) {
    return this.securityService.getSecurityLogs(user.userId);
  }
}

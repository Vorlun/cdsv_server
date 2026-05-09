import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { AuthModule } from '../auth/auth.module';
import { PrismaModule } from '../../prisma/prisma.module';
import { SecurityOpsController } from './security-ops.controller';
import { SecurityController } from './security.controller';
import { SecurityService } from './security.service';
import { SocSecurityOpsService } from './soc-security-ops.service';

@Module({
  imports: [AuthModule, PrismaModule, ConfigModule],
  controllers: [SecurityController, SecurityOpsController],
  providers: [SecurityService, SocSecurityOpsService, JwtAuthGuard, RolesGuard],
  exports: [SecurityService, SocSecurityOpsService],
})
export class SecurityModule {}

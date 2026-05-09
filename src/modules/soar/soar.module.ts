import { Module } from '@nestjs/common';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { AuthModule } from '../auth/auth.module';
import { PrismaModule } from '../../prisma/prisma.module';
import { SoarController } from './soar.controller';
import { SoarService } from './soar.service';

@Module({
  imports: [AuthModule, PrismaModule],
  controllers: [SoarController],
  providers: [SoarService, JwtAuthGuard, RolesGuard],
})
export class SoarModule {}

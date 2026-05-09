import { Module } from '@nestjs/common';

import { PrismaModule } from '../../prisma/prisma.module';

import { AuthModule } from '../auth/auth.module';

import { ExportAckController } from './export-ack.controller';
import { SiemLogsController } from './siem-logs.controller';
import { SiemLogsService } from './siem-logs.service';

@Module({
  imports: [
    PrismaModule,
    AuthModule,
  ],

  controllers: [
    SiemLogsController,
    ExportAckController,
  ],

  providers: [
    SiemLogsService,
  ],
})
export class SiemLogsModule {}
import { Module } from '@nestjs/common';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { AuthModule } from '../auth/auth.module';
import { UploadController } from './upload.controller';
import { UploadService } from './upload.service';
import { TelemetryModule } from '../telemetry/telemetry.module';
import { ForensicsModule } from '../forensics/forensics.module';

@Module({
  imports: [AuthModule, TelemetryModule, ForensicsModule],
  controllers: [UploadController],
  providers: [UploadService, JwtAuthGuard],
})
export class UploadModule {}

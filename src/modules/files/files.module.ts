import { Module } from '@nestjs/common';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { AuthModule } from '../auth/auth.module';
import { FilesController, VaultController } from './files.controller';
import { FilesService } from './files.service';
import { ForensicsModule } from '../forensics/forensics.module';

@Module({
  imports: [AuthModule, ForensicsModule],
  controllers: [FilesController, VaultController],
  providers: [FilesService, JwtAuthGuard],
  exports: [FilesService],
})
export class FilesModule {}

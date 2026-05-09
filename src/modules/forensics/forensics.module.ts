import { Module } from '@nestjs/common';
import { ForensicAnalysisService } from './forensic-analysis.service';

@Module({
  providers: [ForensicAnalysisService],
  exports: [ForensicAnalysisService],
})
export class ForensicsModule {}

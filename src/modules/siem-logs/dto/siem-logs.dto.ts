import { Allow, IsArray, IsOptional, IsString, MaxLength, ValidateNested } from 'class-validator';
import { Type } from 'class-transformer';

export class LogsFilterCriteriaDto {
  @IsOptional()
  @IsString()
  @MaxLength(220)
  q?: string;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  severity?: string;

  @IsOptional()
  @IsString()
  @MaxLength(80)
  action?: string;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  result?: string;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  dateRange?: string;
}

export class LogsFilterBodyDto {
  @ValidateNested()
  @Type(() => LogsFilterCriteriaDto)
  criteria!: LogsFilterCriteriaDto;
}

export class LogAnalystActionDto {
  @IsString()
  @MaxLength(64)
  type!: string;

  @IsString()
  @MaxLength(96)
  logId!: string;

  @IsString()
  @MaxLength(254)
  actor!: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  socRole?: string;

  @IsOptional()
  @IsString()
  @MaxLength(45)
  targetIp?: string;

  @IsOptional()
  @IsString()
  @MaxLength(400)
  detail?: string;
}

export class LogsExportDto {
  @IsString()
  @MaxLength(16)
  format!: string;

  @IsOptional()
  @Allow()
  @IsArray()
  rows?: unknown[];

  @IsOptional()
  @IsString()
  @MaxLength(120)
  facet?: string;

  @IsOptional()
  @IsString()
  @MaxLength(254)
  actor?: string;

  @IsOptional()
  @IsString()
  @MaxLength(64)
  socRole?: string;
}

export class LogsReplayDto {
  @IsOptional()
  @IsString()
  @MaxLength(32)
  window?: string;

  @IsOptional()
  @IsString()
  @MaxLength(254)
  actor?: string;
}

export class LogsSearchQueryDto {
  @IsOptional()
  @IsString()
  @MaxLength(220)
  q?: string;

  @IsOptional()
  @IsString()
  @MaxLength(8)
  limit?: string;
}

export class LogsFeedQueryDto {
  @IsOptional()
  @IsString()
  @MaxLength(8)
  limit?: string;

  @IsOptional()
  @IsString()
  @MaxLength(8)
  hours?: string;
}

export class LogsStreamQueryDto {
  @IsOptional()
  @IsString()
  @MaxLength(40)
  since?: string;
}

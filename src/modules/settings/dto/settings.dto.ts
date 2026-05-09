import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Type } from 'class-transformer';
import {
  IsBoolean,
  IsIn,
  IsObject,
  IsOptional,
  ValidateNested,
} from 'class-validator';

export class NotificationsDto {
  @ApiProperty()
  @IsBoolean()
  email!: boolean;

  @ApiProperty()
  @IsBoolean()
  suspiciousActivity!: boolean;

  @ApiProperty()
  @IsBoolean()
  uploadAnomalies!: boolean;
}

export class SettingsDto {
  @ApiProperty()
  @IsBoolean()
  mfaEnabled!: boolean;

  @ApiProperty({
    enum: ['standard', 'strict', 'paranoid', 'balanced', 'relaxed'],
  })
  @IsIn(['standard', 'strict', 'paranoid', 'balanced', 'relaxed'])
  securityMode!: string;

  @ApiProperty({
    enum: [
      'vault_hardened',
      'vault_standard',
      'dual_region_encrypted',
      'retention_balanced',
    ],
  })
  @IsIn([
    'vault_hardened',
    'vault_standard',
    'dual_region_encrypted',
    'retention_balanced',
  ])
  storageMode!: string;

  @ApiProperty({ type: () => NotificationsDto })
  @IsObject()
  @ValidateNested()
  @Type(() => NotificationsDto)
  notifications!: NotificationsDto;

  @ApiPropertyOptional({ type: Object })
  @IsOptional()
  @IsObject()
  clientMeta?: Record<string, unknown>;
}

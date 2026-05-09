import { ApiPropertyOptional } from '@nestjs/swagger';
import { IsOptional, Matches } from 'class-validator';

export class UploadDto {
  @ApiPropertyOptional({
    description: 'Optional client-provided SHA-256 hash',
    example: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  })
  @IsOptional()
  @Matches(/^[a-f0-9]{64}$/i, {
    message: 'clientSha256 must be a 64-character SHA-256 hex string',
  })
  clientSha256?: string;
}

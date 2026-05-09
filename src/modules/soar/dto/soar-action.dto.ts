import { IsOptional, IsString, MinLength } from 'class-validator';

export class SoarActionDto {
  @IsString()
  @MinLength(4)
  incidentId!: string;

  @IsString()
  @MinLength(2)
  action!: string;

  @IsOptional()
  @IsString()
  actor?: string;

  @IsOptional()
  @IsString()
  @MinLength(3)
  assigneeEmail?: string;
}

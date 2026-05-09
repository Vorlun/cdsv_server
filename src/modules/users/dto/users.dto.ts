import {
  IsEmail,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  MaxLength,
  MinLength,
} from 'class-validator';

const ROLE_VALUES = ['admin', 'analyst', 'user', 'viewer'] as const;

export class CreateUserDto {
  @IsEmail()
  email!: string;

  @IsString()
  @MinLength(2)
  @MaxLength(200)
  fullName!: string;

  @IsString()
  @MinLength(10)
  @MaxLength(256)
  password!: string;

  @IsOptional()
  @IsIn(ROLE_VALUES)
  role?: (typeof ROLE_VALUES)[number];

  @IsOptional()
  @IsString()
  @MaxLength(120)
  department?: string;
}

export class UpdateUserDto {
  @IsOptional()
  @IsString()
  @MinLength(2)
  @MaxLength(200)
  fullName?: string;

  @IsOptional()
  @IsEmail()
  email?: string;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  role?: string;

  @IsOptional()
  @IsString()
  @MaxLength(32)
  status?: string;

  @IsOptional()
  @IsString()
  @MaxLength(120)
  department?: string;

  @IsOptional()
  @IsString()
  @MaxLength(4000)
  notes?: string;

  @IsOptional()
  @IsString()
  @MaxLength(2048)
  avatarUrl?: string | null;

  @IsOptional()
  @IsInt()
  deviceQuota?: number;

  @IsOptional()
  @IsString()
  @MinLength(10)
  @MaxLength(256)
  password?: string;
}

export class ResetPasswordDto {
  @IsString()
  @MinLength(10)
  @MaxLength(256)
  newPassword!: string;
}

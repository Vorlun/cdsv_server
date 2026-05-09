import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Post,
  UnauthorizedException,
} from '@nestjs/common';
import { ApiBody, ApiResponse, ApiTags } from '@nestjs/swagger';
import { AuthService } from './auth.service';
import {
  ChangePasswordDto,
  LoginDto,
  RefreshDto,
  RegisterDto,
  VerifyPasswordDto,
} from './dto/auth.dto';

@ApiTags('Auth')
@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Post('mock-token')
  @ApiResponse({ status: 200, description: 'Issue mock token' })
  issueMockToken(): Promise<{ accessToken: string }> {
    return this.authService.signMockToken();
  }

  @Post('login')
  @ApiBody({ type: LoginDto })
  @ApiResponse({ status: 200, description: 'Authenticated user token pair' })
  login(@Body() body: LoginDto) {
    return this.authService.login(body.email ?? body.username ?? 'soc-analyst', body.password ?? '');
  }

  @Post('refresh')
  @ApiBody({ type: RefreshDto })
  @ApiResponse({ status: 200, description: 'Refresh token pair' })
  async refresh(@Body() body: RefreshDto) {
    try {
      return await this.authService.refresh(body.refreshToken);
    } catch {
      throw new UnauthorizedException('Invalid refresh token');
    }
  }

  @Post('register')
  @HttpCode(HttpStatus.CREATED)
  @ApiBody({ type: RegisterDto })
  @ApiResponse({ status: 201, description: 'User registered successfully' })
  register(@Body() body: RegisterDto) {
    return this.authService.register(body);
  }

  @Post('verify-password')
  @ApiBody({ type: VerifyPasswordDto })
  @ApiResponse({ status: 200, description: 'Password verification result' })
  verifyPassword(@Body() body: VerifyPasswordDto) {
    return this.authService.verifyPassword(body.email, body.password);
  }

  @Post('password')
  @ApiBody({ type: ChangePasswordDto })
  @ApiResponse({ status: 200, description: 'Password changed' })
  changePassword(@Body() body: ChangePasswordDto) {
    return this.authService.changePassword(
      body.email,
      body.currentPassword,
      body.newPassword,
    );
  }
}

import {
  Body,
  Controller,
  Delete,
  Get,
  Param,
  Patch,
  Post,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import type { Request } from 'express';
import { ApiBearerAuth, ApiResponse, ApiTags } from '@nestjs/swagger';
import { JwtAuthGuard } from '../../common/guards/jwt-auth.guard';
import { RolesGuard } from '../../common/guards/roles.guard';
import { Roles } from '../../common/decorators/roles.decorator';
import { CurrentUser } from '../../common/decorators/current-user.decorator';
import { UsersService, type ActorContext } from './users.service';
import { CreateUserDto, ResetPasswordDto, UpdateUserDto } from './dto/users.dto';

@ApiTags('Users')
@ApiBearerAuth()
@Controller('users')
@UseGuards(JwtAuthGuard, RolesGuard)
@Roles('admin')
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  private actor(user?: { userId?: string; email?: string }): ActorContext {
    return { userId: user?.userId ?? 'unknown', email: user?.email };
  }

  @Get()
  @ApiResponse({ status: 200, description: 'Paginated user list' })
  list(
    @Query('search') search?: string,
    @Query('role') role?: string,
    @Query('status') status?: string,
    @Query('sort') sort?: string,
    @Query('sortDir') sortDir?: string,
    @Query('page') page?: string,
    @Query('pageSize') pageSize?: string,
  ) {
    return this.usersService.list({
      search,
      role,
      status,
      sort,
      sortDir,
      page: page ? Number(page) : 1,
      pageSize: pageSize ? Number(pageSize) : 20,
    });
  }

  @Get('signals/directory')
  @ApiResponse({ status: 200, description: 'Recent IAM audit signals for SOC directory feed' })
  directorySignals() {
    return this.usersService.directorySignals();
  }

  @Get(':id/activity')
  @ApiResponse({ status: 200, description: 'Forensic activity timeline for user' })
  activity(@CurrentUser() user: { userId?: string; email?: string }, @Param('id') id: string) {
    return this.usersService.getActivity(this.actor(user), id);
  }

  @Get(':id/files')
  @ApiResponse({ status: 200, description: 'Files uploaded by user' })
  files(@CurrentUser() user: { userId?: string; email?: string }, @Param('id') id: string) {
    return this.usersService.getFiles(this.actor(user), id);
  }

  @Post(':id/reset-password')
  @ApiResponse({ status: 200, description: 'Admin reset password + revoke sessions' })
  resetPassword(
    @CurrentUser() user: { userId?: string; email?: string },
    @Param('id') id: string,
    @Body() body: ResetPasswordDto,
    @Req() req: Request,
  ) {
    return this.usersService.resetPassword(this.actor(user), id, body.newPassword, req);
  }

  @Post(':id/revoke-sessions')
  @ApiResponse({ status: 200, description: 'Revoke persisted sessions for user' })
  revokeSessions(
    @CurrentUser() user: { userId?: string; email?: string },
    @Param('id') id: string,
    @Req() req: Request,
  ) {
    return this.usersService.revokeSessions(this.actor(user), id, req);
  }

  @Get(':id')
  @ApiResponse({ status: 200, description: 'User detail profile for admin console' })
  detail(@CurrentUser() user: { userId?: string; email?: string }, @Param('id') id: string) {
    return this.usersService.getDetail(this.actor(user), id);
  }

  @Post()
  @ApiResponse({ status: 201, description: 'Created user' })
  create(
    @CurrentUser() user: { userId?: string; email?: string },
    @Body() body: CreateUserDto,
    @Req() req: Request,
  ) {
    return this.usersService.createUser(this.actor(user), body, req);
  }

  @Patch(':id')
  @ApiResponse({ status: 200, description: 'Updated user' })
  update(
    @CurrentUser() user: { userId?: string; email?: string },
    @Param('id') id: string,
    @Body() body: UpdateUserDto,
    @Req() req: Request,
  ) {
    return this.usersService.updateUser(this.actor(user), id, body, req);
  }

  @Delete(':id')
  @ApiResponse({ status: 200, description: 'Soft deleted user' })
  remove(
    @CurrentUser() user: { userId?: string; email?: string },
    @Param('id') id: string,
    @Req() req: Request,
  ) {
    return this.usersService.deleteUser(this.actor(user), id, req);
  }
}

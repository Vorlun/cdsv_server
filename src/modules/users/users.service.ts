import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import { Request } from 'express';
import { randomUUID } from 'crypto';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';
import { AuthService } from '../auth/auth.service';
import { CreateUserDto, UpdateUserDto } from './dto/users.dto';

export type UserRole = 'admin' | 'analyst' | 'user' | 'viewer';

export interface UserListItem {
  id: string;
  email: string;
  fullName: string;
  role: UserRole;
  status: 'active' | 'suspended';
  uploadCount: number;
  deviceCount: number;
  suspiciousSessionCount: number;
  lastActivity: string | null;
  lastLoginAt: string | null;
  createdAt: string;
  department: string | null;
}

export interface ActorContext {
  userId: string;
  email?: string;
}

const ALLOWED_ROLES: UserRole[] = ['admin', 'analyst', 'user', 'viewer'];

@Injectable()
export class UsersService {
  private readonly logger = new Logger(UsersService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly authService: AuthService,
  ) {}

  private clientMeta(req?: Request): { ip?: string; userAgent?: string } {
    if (!req) return {};
    const xf = req.headers['x-forwarded-for'];
    const raw =
      typeof xf === 'string'
        ? xf.split(',')[0]?.trim()
        : Array.isArray(xf)
          ? xf[0]
          : undefined;
    return {
      ip: raw || req.ip || undefined,
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : undefined,
    };
  }

  private async audit(
    actor: ActorContext,
    action: string,
    targetUserId: string | null,
    metadata?: Record<string, unknown>,
    req?: Request,
  ): Promise<void> {
    const { ip, userAgent } = this.clientMeta(req);
    try {
      await this.prisma.adminAuditLog.create({
        data: {
          id: randomUUID(),
          actorUserId: actor.userId,
          actorEmail: actor.email ?? null,
          action,
          targetUserId,
          metadata: (metadata ?? undefined) as Prisma.InputJsonValue | undefined,
          ip: ip ?? null,
          userAgent: userAgent ?? null,
        },
      });
    } catch (e) {
      this.logger.warn(`Audit log failed (${action}): ${e instanceof Error ? e.message : 'unknown'}`);
    }
  }

  private parseRole(raw?: string): UserRole | undefined {
    if (!raw || typeof raw !== 'string') return undefined;
    const k = raw.replace(/\s+/g, '').toLowerCase();
    if (k === 'admin') return 'admin';
    if (k === 'analyst') return 'analyst';
    if (k === 'user') return 'user';
    if (k === 'viewer') return 'viewer';
    return undefined;
  }

  private parseStatus(raw?: string): 'active' | 'suspended' | undefined {
    if (!raw || typeof raw !== 'string') return undefined;
    const k = raw.replace(/\s+/g, '').toLowerCase();
    if (k === 'active') return 'active';
    if (k === 'suspended') return 'suspended';
    return undefined;
  }

  private async countActiveAdmins(): Promise<number> {
    return this.prisma.user.count({
      where: { role: 'admin', deletedAt: null },
    });
  }

  private async assertAdminInvariant(params: {
    actor: ActorContext;
    targetId: string;
    prevRole: UserRole;
    nextRole?: UserRole;
    operation: 'demote' | 'delete';
  }): Promise<void> {
    const admins = await this.countActiveAdmins();

    if (params.operation === 'delete') {
      if (params.actor.userId === params.targetId && params.actor.userId !== 'admin-static') {
        throw new ForbiddenException('Cannot delete your own account');
      }
      if (params.prevRole === 'admin' && admins <= 1) {
        throw new ForbiddenException('Cannot remove the last platform administrator');
      }
      return;
    }

    const becomingNonAdmin =
      params.nextRole !== undefined && params.nextRole !== 'admin';
    if (params.prevRole === 'admin' && becomingNonAdmin && admins <= 1) {
      throw new ForbiddenException('Cannot remove the last platform administrator');
    }
    if (
      params.actor.userId === params.targetId &&
      params.actor.userId !== 'admin-static' &&
      becomingNonAdmin
    ) {
      throw new ForbiddenException('Self-demotion blocked — assign another administrator first');
    }
  }

  async list(params: {
    search?: string;
    role?: string;
    status?: string;
    sort?: string;
    sortDir?: string;
    page?: number;
    pageSize?: number;
  }): Promise<{ data: UserListItem[]; total: number; page: number; pageSize: number }> {
    const page = Math.max(1, params.page ?? 1);
    const pageSize = Math.min(100, Math.max(1, params.pageSize ?? 20));
    const skip = (page - 1) * pageSize;

    const where: Record<string, unknown> = { deletedAt: null };

    if (params.search?.trim()) {
      const q = params.search.trim();
      where.OR = [
        { email: { contains: q, mode: 'insensitive' } },
        { fullName: { contains: q, mode: 'insensitive' } },
      ];
    }

    const roleParsed = this.parseRole(params.role);
    if (roleParsed) where.role = roleParsed;

    const st = this.parseStatus(params.status);
    if (st) where.status = st;

    const sortKey = (params.sort ?? 'created').toLowerCase();
    const dir = params.sortDir === 'asc' ? 'asc' : 'desc';
    let orderBy: Record<string, 'asc' | 'desc'> = { createdAt: dir };
    if (sortKey === 'name' || sortKey === 'fullname') orderBy = { fullName: dir };
    if (sortKey === 'email') orderBy = { email: dir };
    if (sortKey === 'role') orderBy = { role: dir };
    if (sortKey === 'status') orderBy = { status: dir };
    if (sortKey === 'lastlogin' || sortKey === 'lastactivity') orderBy = { lastLoginAt: dir };

    try {
      const total = await this.prisma.user.count({ where });
      const slice = await this.prisma.user.findMany({
        where,
        skip,
        take: pageSize,
        orderBy,
        select: {
          id: true,
          email: true,
          fullName: true,
          role: true,
          status: true,
          department: true,
          createdAt: true,
          updatedAt: true,
          lastLoginAt: true,
          _count: { select: { files: true } },
          sessions: {
            select: { id: true, status: true, ip: true },
          },
          events: {
            orderBy: { createdAt: 'desc' },
            take: 1,
            select: { createdAt: true },
          },
        },
      });

      const data: UserListItem[] = slice.map((u) => {
        const role = (ALLOWED_ROLES.includes(u.role as UserRole) ? u.role : 'user') as UserRole;
        const status =
          u.status === 'suspended' ? 'suspended' : ('active' as const);
        const suspiciousSessionCount = u.sessions.filter(
          (s) => s.status === 'suspicious' || s.status === 'blocked',
        ).length;
        const lastEv = u.events[0]?.createdAt;
        const lastActivity =
          lastEv && u.lastLoginAt
            ? (lastEv > u.lastLoginAt ? lastEv : u.lastLoginAt).toISOString()
            : lastEv?.toISOString() ?? u.lastLoginAt?.toISOString() ?? u.updatedAt.toISOString();

        return {
          id: u.id,
          email: u.email,
          fullName: u.fullName,
          role,
          status,
          uploadCount: u._count.files,
          deviceCount: u.sessions.length,
          suspiciousSessionCount,
          lastActivity,
          lastLoginAt: u.lastLoginAt?.toISOString() ?? null,
          createdAt: u.createdAt.toISOString(),
          department: u.department ?? null,
        };
      });

      return { data, total, page, pageSize };
    } catch (err) {
      this.logger.error(`Failed to list users: ${err instanceof Error ? err.message : 'unknown'}`);
      return { data: [], total: 0, page, pageSize };
    }
  }

  async getDetail(actor: ActorContext, id: string): Promise<Record<string, unknown>> {
    const user = await this.prisma.user.findFirst({
      where: { id, deletedAt: null },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        status: true,
        department: true,
        notes: true,
        avatarUrl: true,
        deviceQuota: true,
        createdAt: true,
        updatedAt: true,
        lastLoginAt: true,
        _count: { select: { files: true } },
      },
    });
    if (!user) throw new NotFoundException(`User ${id} not found`);

    const sessions = await this.prisma.session.findMany({
      where: { userId: id },
      orderBy: { lastActive: 'desc' },
      take: 12,
    });

    const failedLogins = await this.prisma.securityEvent.count({
      where: {
        userId: id,
        OR: [
          { eventType: { contains: 'fail', mode: 'insensitive' } },
          { severity: { in: ['high', 'critical'] } },
        ],
      },
    });

    const avgThreat = await this.prisma.threatAnalysis.aggregate({
      where: { userId: id },
      _avg: { anomalyScore: true },
    });

    const threatScore = Math.min(
      100,
      Math.round((avgThreat._avg.anomalyScore ?? 18) + Math.min(40, failedLogins * 3)),
    );

    const ips = [...new Set(sessions.map((s) => s.ip).filter(Boolean))];
    const locations = [...new Set(sessions.map((s) => s.location).filter(Boolean))];

    const activityPreview = await this.prisma.activityEvent.findMany({
      where: { userId: id },
      orderBy: { createdAt: 'desc' },
      take: 12,
      select: {
        id: true,
        type: true,
        severity: true,
        message: true,
        createdAt: true,
      },
    });

    const sessionActive = sessions.some((s) => s.status === 'active');

    void actor;

    const role = (ALLOWED_ROLES.includes(user.role as UserRole) ? user.role : 'user') as UserRole;

    return {
      id: user.id,
      email: user.email,
      fullName: user.fullName,
      role,
      status: user.status === 'suspended' ? 'suspended' : 'active',
      department: user.department ?? null,
      notes: user.notes ?? '',
      avatarUrl: user.avatarUrl ?? null,
      deviceQuota: user.deviceQuota,
      uploadCount: user._count.files,
      createdAt: user.createdAt.toISOString(),
      updatedAt: user.updatedAt.toISOString(),
      lastLoginAt: user.lastLoginAt?.toISOString() ?? null,
      failedLogins,
      ips,
      locations,
      threatScore,
      sessionActive,
      sessions: sessions.map((s) => ({
        id: s.id,
        device: s.device,
        ip: s.ip,
        location: s.location,
        status: s.status,
        trusted: s.status !== 'suspicious' && s.status !== 'blocked',
        lastActive: s.lastActive.toISOString(),
      })),
      activityPreview: activityPreview.map((a) => ({
        id: a.id,
        iconKey: 'activity',
        title: `[${a.type}] ${a.message}`,
        time: a.createdAt.toISOString(),
      })),
    };
  }

  async getActivity(_actor: ActorContext, id: string): Promise<Record<string, unknown>> {
    const exists = await this.prisma.user.findFirst({
      where: { id, deletedAt: null },
      select: { id: true },
    });
    if (!exists) throw new NotFoundException(`User ${id} not found`);

    const [uploads, activityEvents, securityEvents, telemetryLogs] = await Promise.all([
      this.prisma.uploadLog.findMany({
        where: { userId: id },
        orderBy: { createdAt: 'desc' },
        take: 35,
      }),
      this.prisma.activityEvent.findMany({
        where: { userId: id },
        orderBy: { createdAt: 'desc' },
        take: 35,
      }),
      this.prisma.securityEvent.findMany({
        where: { userId: id },
        orderBy: { createdAt: 'desc' },
        take: 35,
      }),
      this.prisma.telemetryLog.findMany({
        where: { userId: id },
        orderBy: { createdAt: 'desc' },
        take: 35,
      }),
    ]);

    const sessions = await this.prisma.session.findMany({
      where: { userId: id },
      orderBy: { lastActive: 'desc' },
      take: 20,
    });

    return {
      uploads: uploads.map((u) => ({
        id: u.id,
        pipelineStage: u.pipelineStage,
        status: u.status,
        message: u.message,
        riskLevel: u.riskLevel,
        createdAt: u.createdAt.toISOString(),
      })),
      activityEvents: activityEvents.map((e) => ({
        id: e.id,
        type: e.type,
        severity: e.severity,
        source: e.source,
        message: e.message,
        createdAt: e.createdAt.toISOString(),
      })),
      securityEvents: securityEvents.map((e) => ({
        id: e.id,
        eventType: e.eventType,
        severity: e.severity,
        message: e.message,
        createdAt: e.createdAt.toISOString(),
      })),
      telemetryLogs: telemetryLogs.map((t) => ({
        id: t.id,
        stage: t.stage,
        status: t.status,
        severity: t.severity,
        message: t.message,
        createdAt: t.createdAt.toISOString(),
      })),
      devices: sessions.map((s) => ({
        device: s.device,
        ip: s.ip,
        location: s.location,
        status: s.status,
        lastActive: s.lastActive.toISOString(),
      })),
    };
  }

  async getFiles(_actor: ActorContext, id: string): Promise<{ files: Record<string, unknown>[] }> {
    const exists = await this.prisma.user.findFirst({
      where: { id, deletedAt: null },
      select: { id: true },
    });
    if (!exists) throw new NotFoundException(`User ${id} not found`);

    const files = await this.prisma.file.findMany({
      where: { userId: id },
      orderBy: { uploadDate: 'desc' },
      take: 80,
      select: {
        id: true,
        name: true,
        originalName: true,
        uploadDate: true,
        threatLevel: true,
        quarantineState: true,
        socState: true,
        securityScore: true,
        mimeType: true,
        size: true,
      },
    });

    return {
      files: files.map((f) => ({
        id: f.id,
        name: f.originalName ?? f.name,
        uploadDate: f.uploadDate.toISOString(),
        threatLevel: f.threatLevel,
        quarantineState: f.quarantineState,
        socState: f.socState,
        securityScore: f.securityScore,
        mimeType: f.mimeType ?? null,
        size: f.size ?? null,
      })),
    };
  }

  async directorySignals(): Promise<{ items: Record<string, unknown>[] }> {
    const rows = await this.prisma.adminAuditLog.findMany({
      orderBy: { createdAt: 'desc' },
      take: 30,
    });

    const items = rows.map((r) => ({
      id: r.id,
      action: r.action,
      actorEmail: r.actorEmail,
      targetUserId: r.targetUserId,
      createdAt: r.createdAt.toISOString(),
      summary: this.formatAuditSummary(r.action, r.metadata),
    }));

    return { items };
  }

  private formatAuditSummary(action: string, meta: unknown): string {
    const m = meta && typeof meta === 'object' ? (meta as Record<string, unknown>) : {};
    switch (action) {
      case 'user.role_changed':
        return `Role ${String(m.previous ?? '—')} → ${String(m.next ?? '—')}`;
      case 'user.status_changed':
        return `Status ${String(m.previous ?? '—')} → ${String(m.next ?? '—')}`;
      case 'user.updated':
        return 'Profile updated';
      case 'user.created':
        return `Provisioned ${String(m.email ?? '')}`;
      case 'user.deleted':
        return 'Identity removed';
      case 'user.password_reset':
        return 'Credential rotated';
      case 'user.sessions_revoked':
        return 'Sessions revoked';
      default:
        return action.replace(/\./g, ' ');
    }
  }

  async createUser(actor: ActorContext, dto: CreateUserDto, req?: Request): Promise<UserListItem> {
    const email = dto.email.toLowerCase().trim();
    const role = this.parseRole(dto.role) ?? 'user';

    const clash = await this.prisma.user.findFirst({
      where: { email, deletedAt: null },
    });
    if (clash) throw new ConflictException('Email already exists');

    const hashed = await this.authService.hashPlainPassword(dto.password);

    const created = await this.prisma.user.create({
      data: {
        email,
        fullName: dto.fullName.trim(),
        password: hashed,
        role,
        status: 'active',
        department: dto.department?.trim() || null,
      },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        status: true,
        department: true,
        createdAt: true,
        updatedAt: true,
        lastLoginAt: true,
        _count: { select: { files: true } },
        sessions: { select: { id: true, status: true, ip: true } },
        events: {
          orderBy: { createdAt: 'desc' },
          take: 1,
          select: { createdAt: true },
        },
      },
    });

    await this.audit(
      actor,
      'user.created',
      created.id,
      { email: created.email, role: created.role },
      req,
    );

    return this.rowToListItem(created);
  }

  async updateUser(
    actor: ActorContext,
    id: string,
    body: UpdateUserDto,
    req?: Request,
  ): Promise<UserListItem> {
    const existing = await this.prisma.user.findFirst({
      where: { id, deletedAt: null },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        status: true,
        department: true,
        notes: true,
        avatarUrl: true,
        deviceQuota: true,
        createdAt: true,
        updatedAt: true,
        lastLoginAt: true,
        _count: { select: { files: true } },
        sessions: { select: { id: true, status: true, ip: true } },
        events: {
          orderBy: { createdAt: 'desc' },
          take: 1,
          select: { createdAt: true },
        },
      },
    });
    if (!existing) throw new NotFoundException(`User ${id} not found`);

    const prevRole = (ALLOWED_ROLES.includes(existing.role as UserRole)
      ? existing.role
      : 'user') as UserRole;

    const patch: Record<string, unknown> = {};
    let roleChanging: UserRole | undefined;
    let statusChanging: 'active' | 'suspended' | undefined;

    if (body.fullName !== undefined) patch.fullName = body.fullName.trim();

    if (body.email !== undefined) {
      const nextEmail = body.email.toLowerCase().trim();
      if (nextEmail !== existing.email.toLowerCase()) {
        const clash = await this.prisma.user.findFirst({
          where: { email: nextEmail, deletedAt: null },
        });
        if (clash && clash.id !== id) throw new ConflictException('Email already exists');
        patch.email = nextEmail;
      }
    }

    if (body.role !== undefined) {
      const nr = this.parseRole(body.role);
      if (!nr) throw new BadRequestException('Invalid role');
      roleChanging = nr;
      patch.role = nr;
      await this.assertAdminInvariant({
        actor,
        targetId: id,
        prevRole,
        nextRole: nr,
        operation: 'demote',
      });
    }

    if (body.status !== undefined) {
      const ns = this.parseStatus(body.status);
      if (!ns) throw new BadRequestException('Invalid status');
      statusChanging = ns;
      patch.status = ns;
      if (ns === 'suspended') {
        await this.prisma.session.deleteMany({ where: { userId: id } });
      }
    }

    if (body.department !== undefined) patch.department = body.department.trim() || null;
    if (body.notes !== undefined) patch.notes = body.notes;
    if (body.avatarUrl !== undefined) patch.avatarUrl = body.avatarUrl || null;
    if (body.deviceQuota !== undefined) patch.deviceQuota = Math.min(99, Math.max(1, body.deviceQuota));

    if (body.password !== undefined && body.password.trim().length >= 10) {
      patch.password = await this.authService.hashPlainPassword(body.password.trim());
      await this.audit(actor, 'user.password_reset', id, { source: 'admin_patch' }, req);
    }

    if (Object.keys(patch).length === 0) {
      return this.rowToListItem(existing);
    }

    const updated = await this.prisma.user.update({
      where: { id },
      data: patch,
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        status: true,
        department: true,
        createdAt: true,
        updatedAt: true,
        lastLoginAt: true,
        _count: { select: { files: true } },
        sessions: { select: { id: true, status: true, ip: true } },
        events: {
          orderBy: { createdAt: 'desc' },
          take: 1,
          select: { createdAt: true },
        },
      },
    });

    await this.audit(actor, 'user.updated', id, { fields: Object.keys(patch) }, req);

    if (roleChanging !== undefined && roleChanging !== prevRole) {
      await this.audit(
        actor,
        'user.role_changed',
        id,
        { previous: prevRole, next: roleChanging },
        req,
      );
    }

    if (statusChanging !== undefined) {
      await this.audit(
        actor,
        'user.status_changed',
        id,
        {
          previous: existing.status,
          next: statusChanging,
        },
        req,
      );
    }

    return this.rowToListItem(updated);
  }

  async resetPassword(
    actor: ActorContext,
    id: string,
    newPassword: string,
    req?: Request,
  ): Promise<{ ok: true }> {
    const existing = await this.prisma.user.findFirst({
      where: { id, deletedAt: null },
      select: { id: true },
    });
    if (!existing) throw new NotFoundException(`User ${id} not found`);

    const hashed = await this.authService.hashPlainPassword(newPassword.trim());
    await this.prisma.user.update({
      where: { id },
      data: { password: hashed },
    });
    await this.prisma.session.deleteMany({ where: { userId: id } });
    await this.audit(actor, 'user.password_reset', id, { source: 'admin_reset' }, req);
    return { ok: true };
  }

  async revokeSessions(actor: ActorContext, id: string, req?: Request): Promise<{ ok: true; removed: number }> {
    const existing = await this.prisma.user.findFirst({
      where: { id, deletedAt: null },
      select: { id: true },
    });
    if (!existing) throw new NotFoundException(`User ${id} not found`);

    const res = await this.prisma.session.deleteMany({ where: { userId: id } });
    await this.audit(actor, 'user.sessions_revoked', id, { count: res.count }, req);
    return { ok: true, removed: res.count };
  }

  async deleteUser(actor: ActorContext, id: string, req?: Request): Promise<{ ok: true }> {
    const existing = await this.prisma.user.findFirst({
      where: { id, deletedAt: null },
      select: { id: true, role: true },
    });
    if (!existing) throw new NotFoundException(`User ${id} not found`);

    const prevRole = (ALLOWED_ROLES.includes(existing.role as UserRole)
      ? existing.role
      : 'user') as UserRole;

    await this.assertAdminInvariant({
      actor,
      targetId: id,
      prevRole,
      operation: 'delete',
    });

    await this.prisma.session.deleteMany({ where: { userId: id } });

    await this.prisma.user.update({
      where: { id },
      data: {
        deletedAt: new Date(),
        status: 'suspended',
        email: `deleted+${id.slice(0, 8)}@invalid.local`,
      },
    });

    await this.audit(actor, 'user.deleted', id, { soft: true }, req);

    return { ok: true };
  }

  private rowToListItem(u: {
    id: string;
    email: string;
    fullName: string;
    role: string;
    status: string;
    department?: string | null;
    createdAt: Date;
    updatedAt: Date;
    lastLoginAt: Date | null;
    _count: { files: number };
    sessions: { id: string; status: string; ip: string }[];
    events: { createdAt: Date }[];
  }): UserListItem {
    const role = (ALLOWED_ROLES.includes(u.role as UserRole) ? u.role : 'user') as UserRole;
    const status = u.status === 'suspended' ? 'suspended' : 'active';
    const suspiciousSessionCount = u.sessions.filter(
      (s) => s.status === 'suspicious' || s.status === 'blocked',
    ).length;
    const lastEv = u.events[0]?.createdAt;
    const lastActivity =
      lastEv && u.lastLoginAt
        ? (lastEv > u.lastLoginAt ? lastEv : u.lastLoginAt).toISOString()
        : lastEv?.toISOString() ?? u.lastLoginAt?.toISOString() ?? u.updatedAt.toISOString();

    return {
      id: u.id,
      email: u.email,
      fullName: u.fullName,
      role,
      status,
      uploadCount: u._count.files,
      deviceCount: u.sessions.length,
      suspiciousSessionCount,
      lastActivity,
      lastLoginAt: u.lastLoginAt?.toISOString() ?? null,
      createdAt: u.createdAt.toISOString(),
      department: u.department ?? null,
    };
  }
}

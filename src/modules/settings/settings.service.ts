import { Injectable } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { SettingsDto } from './dto/settings.dto';

@Injectable()
export class SettingsService {
  constructor(private readonly prisma: PrismaService) {}

  async save(userId: string, dto: SettingsDto): Promise<{ ok: true }> {
    const user = await this.prisma.user.upsert({
      where: { id: userId },
      update: {},
      create: {
        id: userId,
        email: `${userId}@soc.local`,
        fullName: 'SOC Analyst',
      },
    });

    await this.prisma.settings.upsert({
      where: { userId: user.id },
      update: {
        mfaEnabled: dto.mfaEnabled,
        securityMode: dto.securityMode,
        storageMode: dto.storageMode,
        notificationsEmail: dto.notifications.email,
        notificationsSuspiciousActivity: dto.notifications.suspiciousActivity,
        notificationsUploadAnomalies: dto.notifications.uploadAnomalies,
      },
      create: {
        userId: user.id,
        mfaEnabled: dto.mfaEnabled,
        securityMode: dto.securityMode,
        storageMode: dto.storageMode,
        notificationsEmail: dto.notifications.email,
        notificationsSuspiciousActivity: dto.notifications.suspiciousActivity,
        notificationsUploadAnomalies: dto.notifications.uploadAnomalies,
      },
    });

    return { ok: true };
  }
}

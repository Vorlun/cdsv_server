import { Injectable } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';

@Injectable()
export class SessionsService {
  constructor(private readonly prisma: PrismaService) {}

  async list(userId: string): Promise<
    Array<{
      device: string;
      ip: string;
      location: string;
      lastActive: string;
      status: string;
    }>
  > {
    const user = await this.prisma.user.upsert({
      where: { id: userId },
      update: {},
      create: {
        id: userId,
        email: `${userId}@soc.local`,
        fullName: 'SOC Analyst',
      },
    });

    const sessionCount = await this.prisma.session.count({ where: { userId } });
    if (sessionCount === 0) {
      await this.prisma.session.create({
        data: {
          userId: user.id,
          device: 'Linux · Chrome · Analyst',
          ip: '127.0.0.1',
          location: 'Tashkent, UZ',
          status: 'active',
        },
      });
    }

    const sessions = await this.prisma.session.findMany({
      where: { userId },
      orderBy: { lastActive: 'desc' },
    });

    return sessions.map((session) => ({
      device: session.device,
      ip: session.ip,
      location: session.location,
      lastActive: session.lastActive.toISOString(),
      status: session.status,
    }));
  }
}

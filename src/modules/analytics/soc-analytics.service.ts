import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';

function clamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, n));
}

function pctDelta(cur: number, prev: number): number {
  if (prev <= 0) return cur > 0 ? 100 : 0;
  return Math.round(((cur - prev) / prev) * 100);
}

function formatDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

function threatRank(tl: string): number {
  const x = String(tl ?? '').toUpperCase();
  if (x === 'CRITICAL') return 4;
  if (x === 'HIGH') return 3;
  if (x === 'MEDIUM') return 2;
  if (x === 'LOW') return 1;
  return 0;
}

function worstThreat(files: { threatLevel: string }[]): string {
  let w = 'LOW';
  let r = 0;
  for (const f of files) {
    const tr = threatRank(f.threatLevel);
    if (tr > r) {
      r = tr;
      w = f.threatLevel;
    }
  }
  return w || 'LOW';
}

@Injectable()
export class SocAnalyticsService {
  private readonly logger = new Logger(SocAnalyticsService.name);

  constructor(private readonly prisma: PrismaService) {}

  async overview() {
    const now = Date.now();
    const since24 = new Date(now - 24 * 3600_000);
    const since48 = new Date(now - 48 * 3600_000);
    const since72 = new Date(now - 72 * 3600_000);
    const since15m = new Date(now - 15 * 60_000);
    const since60m = new Date(now - 60 * 60_000);

    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      return { syncedAt: new Date().toISOString(), offline: true, kpis: {} };
    }

    try {
      const [
        uploadVolAgg,
        uploads24,
        uploadsPrev24,
        threats24,
        threatsPrev24,
        secEvents24,
        secEventsPrev24,
        activeThreatFiles,
        latencyAgg,
        relayAgg,
        sessionsLive,
        telemetryHour,
        activityHour,
        secHour,
        soarHour,
        suspiciousTa,
        totalTa72,
      ] = await Promise.all([
        this.prisma.file.aggregate({ _sum: { size: true }, _count: true }),
        this.prisma.file.count({ where: { uploadDate: { gte: since24 } } }),
        this.prisma.file.count({ where: { uploadDate: { gte: since48, lt: since24 } } }),
        this.prisma.threatAnalysis.count({ where: { createdAt: { gte: since24 } } }),
        this.prisma.threatAnalysis.count({ where: { createdAt: { gte: since48, lt: since24 } } }),
        this.prisma.securityEvent.count({ where: { createdAt: { gte: since24 } } }),
        this.prisma.securityEvent.count({ where: { createdAt: { gte: since48, lt: since24 } } }),
        this.prisma.file.count({
          where: {
            OR: [
              { threatLevel: { contains: 'HIGH', mode: 'insensitive' } },
              { threatLevel: { contains: 'CRITICAL', mode: 'insensitive' } },
              { status: 'quarantined' },
            ],
          },
        }),
        this.prisma.file.aggregate({
          where: { uploadDurationMs: { not: null } },
          _avg: { uploadDurationMs: true },
        }),
        this.prisma.file.aggregate({ _avg: { replicationHealth: true } }),
        this.prisma.session.count({ where: { lastActive: { gte: since15m } } }),
        this.prisma.telemetryLog.count({ where: { createdAt: { gte: since60m } } }),
        this.prisma.activityEvent.count({ where: { createdAt: { gte: since60m } } }),
        this.prisma.securityEvent.count({ where: { createdAt: { gte: since60m } } }),
        this.prisma.activityEvent.count({
          where: {
            createdAt: { gte: since60m },
            OR: [{ type: { contains: 'SOAR', mode: 'insensitive' } }, { type: { contains: 'PLAYBOOK', mode: 'insensitive' } }],
          },
        }),
        this.prisma.threatAnalysis.count({ where: { createdAt: { gte: since72 }, suspiciousBehavior: true } }),
        this.prisma.threatAnalysis.count({ where: { createdAt: { gte: since72 } } }),
      ]);

      const detectionRate =
        uploads24 > 0 ? Math.round((threats24 / Math.max(1, uploads24)) * 1000) / 10 : threats24 > 0 ? 100 : 0;

      const apiThroughput = Math.round((telemetryHour + activityHour + secHour) / 60);
      const aiCorrelationRate =
        totalTa72 > 0 ? Math.round((suspiciousTa / totalTa72) * 1000) / 10 : 0;

      const relayHealth = Math.round(Number(relayAgg._avg.replicationHealth ?? 96));

      const kpis = {
        totalUploadVolumeBytes: Number(uploadVolAgg._sum.size ?? 0),
        totalFilesIndexed: uploadVolAgg._count,
        activeThreats: activeThreatFiles,
        detectionRatePct: clamp(detectionRate, 0, 999),
        avgScanLatencyMs: Math.round(Number(latencyAgg._avg.uploadDurationMs ?? 0)) || null,
        apiThroughputPerMin: clamp(apiThroughput, 0, 500000),
        realtimeConnections: sessionsLive,
        aiCorrelationRatePct: clamp(aiCorrelationRate, 0, 100),
        relayHealthPct: clamp(relayHealth, 0, 100),
        soarResponses60m: soarHour,
        rollingWindowLabel: '24h vs prior 24h · throughput 60m',
        deltas: {
          uploadsPct: pctDelta(uploads24, uploadsPrev24),
          threatsPct: pctDelta(threats24, threatsPrev24),
          securityEventsPct: pctDelta(secEvents24, secEventsPrev24),
        },
        healthState:
          relayHealth < 70 || activeThreatFiles > 500
            ? 'critical'
            : relayHealth < 85 || threats24 > uploads24 * 2
              ? 'elevated'
              : 'nominal',
      };

      return {
        syncedAt: new Date().toISOString(),
        kpis,
        correlationHint: `Upload pipeline ${uploads24} /24h · Threat analyses ${threats24} · Security stream ${secEvents24} · Telemetry ops ${telemetryHour}/60m`,
      };
    } catch (err) {
      this.logger.error(`analytics overview ${err instanceof Error ? err.message : err}`);
      return { syncedAt: new Date().toISOString(), offline: true, kpis: {} };
    }
  }

  private buildDailyBuckets(items: { createdAt: Date }[], days: number, now = Date.now()) {
    const buckets: Record<string, number> = {};
    for (let i = days - 1; i >= 0; i--) {
      const d = new Date(now - i * 24 * 3600_000);
      buckets[formatDay(d)] = 0;
    }
    for (const item of items) {
      const key = formatDay(item.createdAt);
      if (key in buckets) buckets[key]++;
    }
    return Object.entries(buckets).map(([date, count]) => ({ date, count }));
  }

  async uploadsSeries() {
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 3600_000);
    const rows = await this.prisma.file.findMany({
      where: { uploadDate: { gte: thirtyDaysAgo } },
      select: { uploadDate: true },
    });
    const mapped = rows.map((r) => ({ createdAt: r.uploadDate }));
    return { syncedAt: new Date().toISOString(), uploadsPerDay: this.buildDailyBuckets(mapped, 30) };
  }

  async threatsSlice() {
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 3600_000);
    const [threatLevels, quarantined, mitigated, investigating] = await Promise.all([
      this.prisma.file.groupBy({
        by: ['threatLevel'],
        _count: { id: true },
        orderBy: { _count: { id: 'desc' } },
      }),
      this.prisma.file.count({ where: { status: 'quarantined' } }),
      this.prisma.file.count({
        where: {
          OR: [{ malwareScanStatus: { contains: 'passed', mode: 'insensitive' } }, { threatLevel: 'LOW' }],
          NOT: { status: 'quarantined' },
        },
      }),
      this.prisma.activityEvent.count({
        where: {
          createdAt: { gte: new Date(Date.now() - 72 * 3600_000) },
          type: { contains: 'investigate', mode: 'insensitive' },
        },
      }),
    ]);

    const threatsPerDayRaw = await this.prisma.threatAnalysis.findMany({
      where: { createdAt: { gte: thirtyDaysAgo } },
      select: { createdAt: true },
    });

    return {
      syncedAt: new Date().toISOString(),
      threatLevelDistribution: threatLevels.map((t) => ({ level: t.threatLevel, count: t._count.id })),
      quarantinedCount: quarantined,
      mitigatedApprox: mitigated,
      investigationsTouch: investigating,
      threatsPerDay: this.buildDailyBuckets(threatsPerDayRaw, 30),
    };
  }

  async usersLeaderboard(limit = 25) {
    const take = clamp(limit, 5, 80);
    const fifteen = new Date(Date.now() - 15 * 60_000);
    const rows = await this.prisma.user.findMany({
      where: { deletedAt: null },
      take: 120,
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        status: true,
        createdAt: true,
        _count: { select: { files: true, threatAnalyses: true, sessions: true } },
        files: {
          take: 100,
          orderBy: { uploadDate: 'desc' },
          select: { threatLevel: true, securityScore: true, status: true },
        },
        threatAnalyses: {
          take: 80,
          select: { anomalyScore: true },
        },
        sessions: {
          where: { lastActive: { gte: fifteen } },
          select: { id: true },
        },
        events: { orderBy: { createdAt: 'desc' }, take: 1, select: { createdAt: true } },
      },
    });

    const enriched = rows
      .map((u) => {
        const uploadCount = u._count.files;
        const detections = u._count.threatAnalyses;
        const scores = u.files.map((f) => f.securityScore ?? 0);
        const trustScore =
          scores.length > 0 ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : 100;
        const anomalies =
          u.threatAnalyses.length > 0
            ? u.threatAnalyses.reduce((a, t) => a + Number(t.anomalyScore ?? 0), 0) / u.threatAnalyses.length
            : 0;
        return {
          id: u.id,
          email: u.email,
          fullName: u.fullName,
          role: u.role,
          status: u.status,
          uploads: uploadCount,
          detectionsTriggered: detections,
          anomalyScore: Math.round(anomalies * 10) / 10,
          lastActivity: u.events[0]?.createdAt?.toISOString() ?? u.createdAt.toISOString(),
          activeSessions: u.sessions.length,
          trustScore,
          riskLevel: worstThreat(u.files),
          joinedAt: u.createdAt.toISOString(),
        };
      })
      .sort((a, b) => b.uploads - a.uploads)
      .slice(0, take);

    return { syncedAt: new Date().toISOString(), users: enriched };
  }

  async userForensic(userId: string) {
    const user = await this.prisma.user.findFirst({
      where: { id: userId, deletedAt: null },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        status: true,
        createdAt: true,
        files: {
          orderBy: { uploadDate: 'desc' },
          take: 35,
          select: {
            id: true,
            name: true,
            threatLevel: true,
            mimeType: true,
            uploadDate: true,
            malwareScanStatus: true,
            status: true,
            entropyScore: true,
            heuristicConfidence: true,
          },
        },
        threatAnalyses: {
          orderBy: { createdAt: 'desc' },
          take: 25,
          select: {
            id: true,
            anomalyScore: true,
            suspiciousBehavior: true,
            classification: true,
            createdAt: true,
            fileId: true,
          },
        },
        sessions: {
          orderBy: { lastActive: 'desc' },
          take: 20,
          select: { id: true, ip: true, device: true, location: true, lastActive: true, status: true },
        },
        securityEvents: {
          orderBy: { createdAt: 'desc' },
          take: 25,
          select: { id: true, eventType: true, severity: true, message: true, createdAt: true, source: true },
        },
        events: {
          orderBy: { createdAt: 'desc' },
          take: 25,
          select: { id: true, type: true, severity: true, message: true, createdAt: true, source: true },
        },
        telemetryLogs: {
          orderBy: { createdAt: 'desc' },
          take: 20,
          select: { id: true, stage: true, message: true, severity: true, createdAt: true, latencyMs: true },
        },
      },
    });
    if (!user) throw new NotFoundException(`User ${userId} not found`);
    return { syncedAt: new Date().toISOString(), user };
  }

  async systemMetrics() {
    const t0 = Date.now();
    await this.prisma.$queryRaw`SELECT 1`;
    const dbLatencyMs = Date.now() - t0;
    const mem = process.memoryUsage();
    const storage = await this.prisma.file.aggregate({ _sum: { size: true }, _count: true });
    const tel = await this.prisma.telemetryLog.count({
      where: { createdAt: { gte: new Date(Date.now() - 60 * 60_000) } },
    });

    return {
      syncedAt: new Date().toISOString(),
      dbLatencyMs,
      memoryHeapUsedMb: Math.round(mem.heapUsed / 1024 / 1024),
      memoryHeapTotalMb: Math.round(mem.heapTotal / 1024 / 1024),
      storageBytes: Number(storage._sum.size ?? 0),
      indexedFiles: storage._count,
      websocketThroughputProxyPerMin: Math.round(tel / 60),
      nodeUptimeSec: Math.round(process.uptime()),
    };
  }

  async telemetrySlice() {
    const since24 = new Date(Date.now() - 24 * 3600_000);
    const byStage = await this.prisma.telemetryLog.groupBy({
      by: ['stage'],
      where: { createdAt: { gte: since24 } },
      _count: { id: true },
      orderBy: { _count: { id: 'desc' } },
      take: 12,
    });
    const latency = await this.prisma.telemetryLog.aggregate({
      where: { createdAt: { gte: since24 }, latencyMs: { not: null } },
      _avg: { latencyMs: true },
    });
    return {
      syncedAt: new Date().toISOString(),
      stages24h: byStage.map((s) => ({ stage: s.stage, count: s._count.id })),
      avgLatencyMs: Math.round(Number(latency._avg.latencyMs ?? 0)),
    };
  }

  async aiSlice() {
    const since72 = new Date(Date.now() - 72 * 3600_000);
    const [runs, suspicious, avgScore, cls] = await Promise.all([
      this.prisma.threatAnalysis.count({ where: { createdAt: { gte: since72 } } }),
      this.prisma.threatAnalysis.count({ where: { createdAt: { gte: since72 }, suspiciousBehavior: true } }),
      this.prisma.threatAnalysis.aggregate({
        where: { createdAt: { gte: since72 } },
        _avg: { anomalyScore: true },
      }),
      this.prisma.threatAnalysis.groupBy({
        by: ['classification'],
        where: { createdAt: { gte: since72 } },
        _count: { id: true },
        orderBy: { _count: { id: 'desc' } },
        take: 10,
      }),
    ]);
    const fpTrendDen = Math.max(1, runs - suspicious);
    return {
      syncedAt: new Date().toISOString(),
      modelDetections72h: runs,
      suspiciousSharePct: runs ? Math.round((suspicious / runs) * 1000) / 10 : 0,
      avgConfidenceProxy: Math.round(Number(avgScore._avg.anomalyScore ?? 0)),
      classificationMix: cls.map((c) => ({ label: c.classification, count: c._count.id })),
      escalationRateApprox: runs ? Math.round((suspicious / runs) * 1000) / 10 : 0,
      benignVolumeProxy: fpTrendDen,
    };
  }

  async trendsForensic() {
    const days = 14;
    const start = new Date(Date.now() - days * 24 * 3600_000);
    const [uploads, threats, quar, authEv] = await Promise.all([
      this.prisma.file.findMany({ where: { uploadDate: { gte: start } }, select: { uploadDate: true } }),
      this.prisma.threatAnalysis.findMany({ where: { createdAt: { gte: start } }, select: { createdAt: true } }),
      this.prisma.file.findMany({
        where: { uploadDate: { gte: start }, status: 'quarantined' },
        select: { uploadDate: true },
      }),
      this.prisma.securityEvent.findMany({
        where: {
          createdAt: { gte: start },
          OR: [
            { eventType: { contains: 'AUTH', mode: 'insensitive' } },
            { message: { contains: 'auth', mode: 'insensitive' } },
          ],
        },
        select: { createdAt: true },
      }),
    ]);

    const mapDt = (rows: { uploadDate: Date }[]) => rows.map((r) => ({ createdAt: r.uploadDate }));

    return {
      syncedAt: new Date().toISOString(),
      uploadGrowth: this.buildDailyBuckets(mapDt(uploads), days),
      threatGrowth: this.buildDailyBuckets(threats, days),
      quarantineFreq: this.buildDailyBuckets(mapDt(quar), days),
      authPressure: this.buildDailyBuckets(authEv, days),
    };
  }

  async analyticsFeed(limit = 40) {
    const take = clamp(limit, 15, 120);
    const since = new Date(Date.now() - 72 * 3600_000);

    const [files, tel, sec, act] = await Promise.all([
      this.prisma.file.findMany({
        where: { uploadDate: { gte: since } },
        orderBy: { uploadDate: 'desc' },
        take: Math.ceil(take / 4),
        select: {
          id: true,
          name: true,
          threatLevel: true,
          uploadDate: true,
          user: { select: { email: true } },
        },
      }),
      this.prisma.telemetryLog.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: Math.ceil(take / 4),
        select: { id: true, stage: true, message: true, severity: true, createdAt: true, source: true },
      }),
      this.prisma.securityEvent.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: Math.ceil(take / 4),
      }),
      this.prisma.activityEvent.findMany({
        where: {
          createdAt: { gte: since },
          OR: [{ type: { contains: 'SOAR', mode: 'insensitive' } }, { type: { contains: 'AI', mode: 'insensitive' } }],
        },
        orderBy: { createdAt: 'desc' },
        take: Math.ceil(take / 4),
      }),
    ]);

    type Ev = { id: string; at: string; kind: string; message: string; severity: string };
    const out: Ev[] = [];
    for (const f of files) {
      out.push({
        id: `f-${f.id}`,
        at: f.uploadDate.toISOString(),
        kind: 'UPLOAD',
        message: `${f.name} · ${f.threatLevel} · ${f.user.email}`,
        severity: threatRank(f.threatLevel) >= 3 ? 'high' : 'info',
      });
    }
    for (const t of tel) {
      out.push({
        id: `tl-${t.id}`,
        at: t.createdAt.toISOString(),
        kind: t.stage,
        message: t.message,
        severity: t.severity ?? 'info',
      });
    }
    for (const s of sec) {
      out.push({
        id: `se-${s.id}`,
        at: s.createdAt.toISOString(),
        kind: s.eventType,
        message: s.message,
        severity: s.severity,
      });
    }
    for (const a of act) {
      out.push({
        id: `ae-${a.id}`,
        at: a.createdAt.toISOString(),
        kind: a.type,
        message: a.message,
        severity: a.severity,
      });
    }

    out.sort((x, y) => new Date(y.at).getTime() - new Date(x.at).getTime());
    return { syncedAt: new Date().toISOString(), items: out.slice(0, take) };
  }

  /** Registration timeline + auth anomaly overlay (30d). */
  async usersRegistrationAnalytics() {
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 3600_000);
    const [userRows, authHits] = await Promise.all([
      this.prisma.user.findMany({
        where: { createdAt: { gte: thirtyDaysAgo }, deletedAt: null },
        select: { createdAt: true, status: true },
      }),
      this.prisma.securityEvent.findMany({
        where: {
          createdAt: { gte: thirtyDaysAgo },
          OR: [
            { eventType: { contains: 'AUTH', mode: 'insensitive' } },
            { message: { contains: 'login', mode: 'insensitive' } },
            { message: { contains: 'password', mode: 'insensitive' } },
          ],
        },
        select: { createdAt: true },
      }),
    ]);

    const registrations = this.buildDailyBuckets(
      userRows.map((u) => ({ createdAt: u.createdAt })),
      30,
    );
    const suspiciousSignup = userRows.filter((u) => String(u.status).toLowerCase() !== 'active').length;
    const blockedRegistrations = userRows.filter((u) => String(u.status).toLowerCase() === 'suspended').length;

    const authBuckets = this.buildDailyBuckets(authHits, 30);

    return {
      syncedAt: new Date().toISOString(),
      registrationsPerDay: registrations,
      authAnomaliesPerDay: authBuckets,
      suspiciousSignupWindow: suspiciousSignup,
      blockedRegistrationsWindow: blockedRegistrations,
    };
  }

  /** Dual-axis security chart helpers — merged threat + security counts per day. */
  async securityThreatDualSeries() {
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 3600_000);
    const [sec, thr, malwareHits] = await Promise.all([
      this.prisma.securityEvent.findMany({
        where: { createdAt: { gte: thirtyDaysAgo } },
        select: { createdAt: true },
      }),
      this.prisma.threatAnalysis.findMany({
        where: { createdAt: { gte: thirtyDaysAgo } },
        select: { createdAt: true },
      }),
      this.prisma.file.findMany({
        where: {
          uploadDate: { gte: thirtyDaysAgo },
          OR: [
            { malwareScanStatus: { contains: 'flag', mode: 'insensitive' } },
            { malwareScanStatus: { contains: 'critical', mode: 'insensitive' } },
          ],
        },
        select: { uploadDate: true },
      }),
    ]);

    const secDaily = this.buildDailyBuckets(sec, 30);
    const thrDaily = this.buildDailyBuckets(thr, 30);
    const malDaily = this.buildDailyBuckets(
      malwareHits.map((m) => ({ createdAt: m.uploadDate })),
      30,
    );

    const byDate = new Map<string, { security: number; threats: number; malware: number }>();
    for (const d of secDaily) byDate.set(d.date, { security: d.count, threats: 0, malware: 0 });
    for (const d of thrDaily) {
      const cur = byDate.get(d.date) ?? { security: 0, threats: 0, malware: 0 };
      cur.threats = d.count;
      byDate.set(d.date, cur);
    }
    for (const d of malDaily) {
      const cur = byDate.get(d.date) ?? { security: 0, threats: 0, malware: 0 };
      cur.malware = d.count;
      byDate.set(d.date, cur);
    }

    const merged = [...byDate.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([date, v]) => ({
        date,
        security: v.security,
        threats: v.threats,
        malwareHits: v.malware,
      }));

    return { syncedAt: new Date().toISOString(), series: merged };
  }

  async fileTypeForensic() {
    const rows = await this.prisma.file.groupBy({
      by: ['mimeType'],
      _count: { id: true },
      _avg: { entropyScore: true, heuristicConfidence: true },
      orderBy: { _count: { id: 'desc' } },
      take: 12,
    });

    const total = rows.reduce((s, r) => s + r._count.id, 0) || 1;
    const hotMime = await this.prisma.file.findMany({
      where: {
        OR: [{ threatLevel: { contains: 'HIGH', mode: 'insensitive' } }, { status: 'quarantined' }],
      },
      select: { mimeType: true },
      take: 800,
    });
    const anomalyByMime = new Map<string, number>();
    for (const h of hotMime) {
      const key = h.mimeType ?? 'unknown';
      anomalyByMime.set(key, (anomalyByMime.get(key) ?? 0) + 1);
    }

    return {
      syncedAt: new Date().toISOString(),
      distribution: rows.map((r) => {
        const mime = r.mimeType ?? 'unknown';
        const short = mime.split('/')[1]?.slice(0, 14)?.toUpperCase() ?? 'OTHER';
        const count = r._count.id;
        return {
          type: short,
          mimeType: mime,
          count,
          volumePct: Math.round((count / total) * 1000) / 10,
          anomalyDensity: anomalyByMime.get(mime) ?? 0,
          avgEntropy: Math.round(Number(r._avg.entropyScore ?? 0) * 10) / 10,
          encryptedConfidencePct: Math.round(Number(r._avg.heuristicConfidence ?? 0)),
        };
      }),
    };
  }
}

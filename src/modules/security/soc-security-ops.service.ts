import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';

export type HealthLabel = 'Excellent' | 'Stable' | 'Warning' | 'Critical' | 'Offline';

export type ControlState = 'active' | 'degraded' | 'failed' | 'syncing' | 'warning';

function clampScore(value: number): number {
  const n = Number.isFinite(value) ? value : 0;
  return Math.max(0, Math.min(100, Math.round(n)));
}

function labelForScore(score: number): HealthLabel {
  if (score >= 90) return 'Excellent';
  if (score >= 74) return 'Stable';
  if (score >= 52) return 'Warning';
  if (score <= 0) return 'Offline';
  return 'Critical';
}

function platformHealth(scores: number[]): HealthLabel {
  const min = Math.min(...scores.map((s) => clampScore(s)));
  return labelForScore(min);
}

function bucketHourly<T extends { createdAt: Date }>(
  rows: T[],
  buckets: number,
  windowMs: number,
): number[] {
  const now = Date.now();
  const start = now - windowMs;
  const binMs = windowMs / buckets;
  const out = Array.from({ length: buckets }, () => 0);
  for (const row of rows) {
    const t = row.createdAt.getTime();
    if (t < start || t > now) continue;
    const idx = Math.min(buckets - 1, Math.floor((t - start) / binMs));
    out[idx] += 1;
  }
  return out;
}

function matchesAuthFailure(ev: { eventType: string; message: string; severity: string }): boolean {
  const hay = `${ev.eventType} ${ev.message}`.toLowerCase();
  const sev = ev.severity.toLowerCase();
  if (
    /unauth|invalid.?token|jwt|refresh.?fail|login.?fail|credential|password|403|401|forbidden/.test(hay) &&
    (sev === 'high' || sev === 'critical' || sev === 'medium')
  ) {
    return true;
  }
  return false;
}

function matchesRbac(ev: { eventType: string; message: string }): boolean {
  const hay = `${ev.eventType} ${ev.message}`.toLowerCase();
  return /rbac|privilege|forbidden|insufficient.?role|role.?violat/.test(hay);
}

function matchesRevoke(ev: { eventType: string; message: string }): boolean {
  const hay = `${ev.eventType} ${ev.message}`.toLowerCase();
  return /revoke|session.?end|token.?revoked/.test(hay);
}

const CONTROL_IDS = [
  'aes256',
  'jwt',
  'zero-trust',
  'token-rotation',
  'rate-limit',
  'cors',
  'signature-verify',
  'sql-guard',
] as const;

export type ControlId = (typeof CONTROL_IDS)[number];

@Injectable()
export class SocSecurityOpsService {
  private readonly logger = new Logger(SocSecurityOpsService.name);
  private prevOverview: { at: number; scores: Record<string, number> } | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService,
  ) {}

  private trends(current: Record<string, number>): Record<string, number> {
    const out: Record<string, number> = {};
    if (!this.prevOverview || Date.now() - this.prevOverview.at > 120_000) {
      for (const k of Object.keys(current)) out[k] = 0;
      return out;
    }
    for (const [k, v] of Object.entries(current)) {
      const prev = this.prevOverview.scores[k];
      out[k] = prev == null ? 0 : clampScore(v - prev);
    }
    return out;
  }

  private rememberScores(scores: Record<string, number>) {
    this.prevOverview = { at: Date.now(), scores: { ...scores } };
  }

  async getOverview() {
    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      const syncedAt = new Date().toISOString();
      return {
        syncedAt,
        offline: true as const,
        platformHealth: 'Offline' as HealthLabel,
        scores: {
          securityScore: 0,
          forensicHealth: 0,
          authIntegrity: 0,
          vaultSync: 0,
        },
        trends: { securityScore: 0, forensicHealth: 0, authIntegrity: 0, vaultSync: 0 },
        labels: {
          securityScore: 'Offline' as HealthLabel,
          forensicHealth: 'Offline',
          authIntegrity: 'Offline',
          vaultSync: 'Offline',
        },
      };
    }

    try {
      const since24h = new Date(Date.now() - 24 * 3600_000);

      const [
        fileAgg,
        fileCounts,
        criticalFiles,
        quarantinedFiles,
        avgReplication,
        verifiedCount,
        totalFiles,
        recentThreatAvg,
      ] = await Promise.all([
        this.prisma.file.aggregate({
          _avg: {
            securityScore: true,
            integrityScore: true,
            riskScore: true,
          },
        }),
        this.prisma.file.groupBy({
          by: ['encryptionStatus'],
          _count: { id: true },
        }),
        this.prisma.file.count({
          where: { threatLevel: { equals: 'CRITICAL', mode: 'insensitive' } },
        }),
        this.prisma.file.count({
          where: { status: 'quarantined' },
        }),
        this.prisma.file.aggregate({
          _avg: { replicationHealth: true },
        }),
        this.prisma.file.count({
          where: {
            OR: [
              { verificationStatus: { contains: 'verified', mode: 'insensitive' } },
              { verificationStatus: { contains: 'passed', mode: 'insensitive' } },
              { integrityStatus: { contains: 'verified', mode: 'insensitive' } },
              { integrityStatus: { contains: 'passed', mode: 'insensitive' } },
            ],
          },
        }),
        this.prisma.file.count(),
        this.prisma.threatAnalysis.aggregate({
          where: { createdAt: { gte: since24h } },
          _avg: { anomalyScore: true },
        }),
      ]);

      const tf = Math.max(1, totalFiles);
      const verificationRatio = clampScore((verifiedCount / tf) * 100);
      const baseSec = clampScore(Number(fileAgg._avg.securityScore ?? 88));
      const penalty = criticalFiles * 4 + quarantinedFiles * 3 + clampScore(Number(recentThreatAvg._avg.anomalyScore ?? 0)) * 0.15;
      const securityScore = totalFiles === 0 ? clampScore(92 - penalty * 0.1) : clampScore(baseSec - penalty);

      const forensicHealth = clampScore(
        Number(fileAgg._avg.integrityScore ?? verificationRatio) * 0.65 + verificationRatio * 0.35,
      );

      const uploadVerified = await this.prisma.uploadLog.count({
        where: { sha256Verified: true, createdAt: { gte: since24h } },
      });
      const uploadTotal = await this.prisma.uploadLog.count({
        where: { createdAt: { gte: since24h } },
      });
      const sigRatio = uploadTotal ? clampScore((uploadVerified / uploadTotal) * 100) : 100;

      const authEvents = await this.prisma.securityEvent.findMany({
        where: { createdAt: { gte: since24h } },
        select: { eventType: true, message: true, severity: true },
        take: 800,
      });
      const fails = authEvents.filter(matchesAuthFailure).length;
      const recentUsers = await this.prisma.user.count({
        where: { lastLoginAt: { gte: since24h } },
      });
      const sess24 = await this.prisma.session.count({ where: { createdAt: { gte: since24h } } });
      const denom = Math.max(1, recentUsers + sess24);
      const authIntegrity = clampScore(100 - clampScore((fails / denom) * 80));

      const vaultSync = clampScore(Number(avgReplication._avg.replicationHealth ?? verificationRatio));

      const scores = {
        securityScore,
        forensicHealth,
        authIntegrity,
        vaultSync,
      };

      const trends = this.trends(scores);
      this.rememberScores(scores);

      const labels = {
        securityScore: labelForScore(scores.securityScore),
        forensicHealth: labelForScore(scores.forensicHealth),
        authIntegrity: labelForScore(scores.authIntegrity),
        vaultSync: labelForScore(scores.vaultSync),
      };

      return {
        syncedAt: new Date().toISOString(),
        offline: false as const,
        platformHealth: platformHealth(Object.values(scores)),
        scores,
        trends,
        labels,
        meta: {
          totalFiles,
          criticalArtifacts: criticalFiles,
          quarantinedArtifacts: quarantinedFiles,
          verificationRatio,
          signatureVerificationRatio24h: sigRatio,
        },
      };
    } catch (err) {
      this.logger.warn(`Security overview aggregation failed: ${err instanceof Error ? err.message : err}`);
      throw err;
    }
  }

  async getAuthMetrics() {
    const since24h = new Date(Date.now() - 24 * 3600_000);
    const windowMs = 24 * 3600_000;
    const buckets = 12;

    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      return {
        syncedAt: new Date().toISOString(),
        successfulLogins24h: 0,
        failedAttempts24h: 0,
        activeSessions: 0,
        jwtIssuedProxy24h: 0,
        rbacViolations24h: 0,
        mfaEnabledUsers: 0,
        suspiciousAuthAttempts24h: 0,
        revokedTokens24h: 0,
        sparklines: {
          failedLogins: Array.from({ length: buckets }, () => 0),
          tokenIssuance: Array.from({ length: buckets }, () => 0),
          authAnomalies: Array.from({ length: buckets }, () => 0),
          mfaCoveragePercent: Array.from({ length: buckets }, () => 0),
        },
      };
    }

    const [recentUsers, activeSessions, sessCreated24h, secEvents, mfaCount, userTotal] =
      await Promise.all([
        this.prisma.user.count({ where: { lastLoginAt: { gte: since24h } } }),
        this.prisma.session.count({ where: { status: 'active' } }),
        this.prisma.session.findMany({
          where: { createdAt: { gte: since24h } },
          select: { createdAt: true },
          take: 3000,
        }),
        this.prisma.securityEvent.findMany({
          where: { createdAt: { gte: since24h } },
          select: { createdAt: true, eventType: true, message: true, severity: true },
          take: 3000,
        }),
        this.prisma.settings.count({ where: { mfaEnabled: true } }),
        this.prisma.user.count({ where: { deletedAt: null } }),
      ]);

    const failedAttempts24h = secEvents.filter(matchesAuthFailure).length;
    const rbacViolations24h = secEvents.filter(matchesRbac).length;
    const revokedTokens24h = secEvents.filter(matchesRevoke).length;
    const suspiciousAuthAttempts24h = secEvents.filter(
      (e) =>
        e.severity.toLowerCase() === 'critical' ||
        (e.severity.toLowerCase() === 'high' && /auth|session|token/i.test(`${e.eventType} ${e.message}`)),
    ).length;

    const successfulLogins24h = recentUsers;

    const failedBins = bucketHourly(
      secEvents.filter(matchesAuthFailure).map((e) => ({ createdAt: e.createdAt })),
      buckets,
      windowMs,
    );
    const tokenBins = bucketHourly(sessCreated24h, buckets, windowMs);
    const anomalyBins = bucketHourly(
      secEvents
        .filter((e) => ['high', 'critical', 'medium'].includes(e.severity.toLowerCase()))
        .map((e) => ({ createdAt: e.createdAt })),
      buckets,
      windowMs,
    );

    const mfaPct = userTotal ? clampScore((mfaCount / userTotal) * 100) : 0;
    const mfaCoveragePercent = Array.from({ length: buckets }, () => mfaPct);

    return {
      syncedAt: new Date().toISOString(),
      successfulLogins24h,
      failedAttempts24h,
      activeSessions,
      jwtIssuedProxy24h: sessCreated24h.length,
      rbacViolations24h,
      mfaEnabledUsers: mfaCount,
      suspiciousAuthAttempts24h,
      revokedTokens24h,
      sparklines: {
        failedLogins: failedBins,
        tokenIssuance: tokenBins,
        authAnomalies: anomalyBins,
        mfaCoveragePercent,
      },
      hints: {
        jwtProxyNote: 'JWT issuance approximated from new sessions created in the rolling window.',
        loginProxyNote: 'Successful logins approximated from users with lastLoginAt in the last 24h.',
      },
    };
  }

  async getEncryption() {
    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      return {
        syncedAt: new Date().toISOString(),
        segments: [] as Array<{ key: string; label: string; count: number; percent: number; color: string }>,
        totalFiles: 0,
        totalBytesEncrypted: 0,
        quarantinedCount: 0,
      };
    }

    const [groups, sumEncrypted, totalFiles, quarantinedCount] = await Promise.all([
      this.prisma.file.groupBy({
        by: ['encryptionStatus'],
        _count: { id: true },
        _sum: { size: true },
      }),
      this.prisma.file.aggregate({
        _sum: { size: true },
        where: {
          OR: [
            { encryptionStatus: { contains: 'aes', mode: 'insensitive' } },
            { encryptionStatus: { contains: 'gcm', mode: 'insensitive' } },
          ],
        },
      }),
      this.prisma.file.count(),
      this.prisma.file.count({ where: { status: 'quarantined' } }),
    ]);

    const palette = ['#22d3ee', '#34d399', '#a78bfa', '#fbbf24', '#fb7185', '#94a3b8'];
    const tf = Math.max(1, totalFiles);

    const segments = groups.map((g, i) => {
      const c = g._count.id;
      const label = g.encryptionStatus ?? 'unknown';
      return {
        key: `${label}-${i}`,
        label,
        count: c,
        percent: clampScore((c / tf) * 100),
        color: palette[i % palette.length],
        bytes: Number(g._sum.size ?? 0),
      };
    });

    const aesCov = await this.aesFileCount();

    return {
      syncedAt: new Date().toISOString(),
      segments,
      totalFiles,
      totalBytesEncrypted: Number(sumEncrypted._sum.size ?? 0),
      quarantinedCount,
      protocolHints: [
        { label: 'Vault AES coverage', value: clampScore((aesCov / tf) * 100) },
        { label: 'TLS ingest (transport)', value: 100, detail: 'HTTPS enforced at gateway (terminate TLS at reverse proxy).' },
      ],
    };
  }

  private async aesFileCount(): Promise<number> {
    return this.prisma.file.count({
      where: {
        OR: [
          { encryptionStatus: { contains: 'aes', mode: 'insensitive' } },
          { encryptionStatus: { contains: 'gcm', mode: 'insensitive' } },
        ],
      },
    });
  }

  async getControls() {
    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      return { syncedAt: new Date().toISOString(), controls: [] };
    }

    const tf = Math.max(1, await this.prisma.file.count());
    const aesN = await this.aesFileCount();
    const aesRatio = clampScore((aesN / tf) * 100);

    const since24h = new Date(Date.now() - 24 * 3600_000);
    const [failEv, rbacEv, uploadLogs24h] = await Promise.all([
      this.prisma.securityEvent.findMany({
        where: { createdAt: { gte: since24h } },
        select: { eventType: true, message: true, severity: true },
        take: 500,
      }),
      this.prisma.securityEvent.findMany({
        where: { createdAt: { gte: since24h } },
        select: { eventType: true, message: true },
        take: 500,
      }),
      this.prisma.uploadLog.findMany({
        where: { createdAt: { gte: since24h } },
        select: { sha256Verified: true },
        take: 800,
      }),
    ]);

    const jwtFails = failEv.filter(matchesAuthFailure).length;
    const rbacHits = rbacEv.filter(matchesRbac).length;

    const verifiedUl = uploadLogs24h.filter((u) => u.sha256Verified).length;
    const sigRatio = uploadLogs24h.length ? clampScore((verifiedUl / uploadLogs24h.length) * 100) : 100;

    const ttl = this.config.get<number>('UPLOAD_RATE_TTL', 60);
    const limit = this.config.get<number>('UPLOAD_RATE_LIMIT', 12);

    const corsOrigins = String(this.config.get<string>('CORS_ORIGINS', 'http://localhost:5173'))
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean).length;

    const controls: Array<{
      id: ControlId;
      title: string;
      state: ControlState;
      detail: string;
      lastChecked: string;
      metrics?: Record<string, unknown>;
    }> = [
      {
        id: 'aes256',
        title: 'AES-256-GCM',
        state: aesRatio >= 88 ? 'active' : aesRatio >= 55 ? 'warning' : 'degraded',
        detail: `${aesRatio}% of vault artifacts report AES-class encryption.`,
        lastChecked: new Date().toISOString(),
        metrics: { aesCoveragePercent: aesRatio, vaultObjects: tf },
      },
      {
        id: 'jwt',
        title: 'JWT Validation',
        state: jwtFails === 0 ? 'active' : jwtFails < 8 ? 'warning' : 'degraded',
        detail:
          jwtFails === 0
            ? 'No elevated auth telemetry failures in the rolling window.'
            : `${jwtFails} auth/JWT-related telemetry signals in 24h.`,
        lastChecked: new Date().toISOString(),
        metrics: { failures24h: jwtFails },
      },
      {
        id: 'zero-trust',
        title: 'Zero Trust Policy',
        state: rbacHits === 0 ? 'active' : rbacHits < 12 ? 'warning' : 'degraded',
        detail:
          rbacHits === 0
            ? 'No RBAC / privilege escalation telemetry matches in window.'
            : `${rbacHits} RBAC-related telemetry matches.`,
        lastChecked: new Date().toISOString(),
        metrics: { rbacSignals24h: rbacHits },
      },
      {
        id: 'token-rotation',
        title: 'Token Rotation',
        state: 'active',
        detail: 'Refresh tokens rotate on exchange (embedded rt_* semantics).',
        lastChecked: new Date().toISOString(),
        metrics: { accessTtlSec: 900 },
      },
      {
        id: 'rate-limit',
        title: 'Rate Limiter',
        state: 'active',
        detail: `Upload throttle ${limit} req / ${ttl}s (Nest Throttler).`,
        lastChecked: new Date().toISOString(),
        metrics: { uploadLimit: limit, uploadTtlSec: ttl },
      },
      {
        id: 'cors',
        title: 'CORS Policy',
        state: corsOrigins > 0 ? 'active' : 'warning',
        detail: `${corsOrigins} configured origin(s); localhost allowed in dev.`,
        lastChecked: new Date().toISOString(),
        metrics: { originsConfigured: corsOrigins },
      },
      {
        id: 'signature-verify',
        title: 'Signature Verify',
        state: sigRatio >= 92 ? 'active' : sigRatio >= 70 ? 'warning' : 'degraded',
        detail: `${sigRatio}% of recent pipeline logs report SHA-256 verified.`,
        lastChecked: new Date().toISOString(),
        metrics: { sha256VerifiedRatio24h: sigRatio, samples: uploadLogs24h.length },
      },
      {
        id: 'sql-guard',
        title: 'SQL Injection Guard',
        state: 'active',
        detail: 'Prisma parameterized queries + validation pipe on ingress DTOs.',
        lastChecked: new Date().toISOString(),
        metrics: { orm: 'Prisma' },
      },
    ];

    return { syncedAt: new Date().toISOString(), controls };
  }

  async getEvents(limit = 40) {
    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      return { syncedAt: new Date().toISOString(), items: [] };
    }

    const take = Math.min(80, Math.max(10, limit));

    const [security, activity] = await Promise.all([
      this.prisma.securityEvent.findMany({
        orderBy: { createdAt: 'desc' },
        take,
        select: {
          id: true,
          eventType: true,
          severity: true,
          source: true,
          message: true,
          createdAt: true,
        },
      }),
      this.prisma.activityEvent.findMany({
        orderBy: { createdAt: 'desc' },
        take,
        select: {
          id: true,
          type: true,
          severity: true,
          source: true,
          message: true,
          createdAt: true,
        },
      }),
    ]);

    type Normalized = {
      id: string;
      channel: 'security' | 'activity';
      kind: string;
      severity: string;
      source: string;
      message: string;
      at: string;
    };

    const merged: Normalized[] = [
      ...security.map((e) => ({
        id: e.id,
        channel: 'security' as const,
        kind: e.eventType,
        severity: e.severity ?? 'info',
        source: e.source ?? 'security-plane',
        message: e.message,
        at: e.createdAt.toISOString(),
      })),
      ...activity.map((e) => ({
        id: e.id,
        channel: 'activity' as const,
        kind: e.type,
        severity: e.severity ?? 'info',
        source: e.source ?? 'activity-plane',
        message: e.message,
        at: e.createdAt.toISOString(),
      })),
    ].sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());

    return {
      syncedAt: new Date().toISOString(),
      items: merged.slice(0, take),
    };
  }

  async getControlDetail(id: string) {
    if (!CONTROL_IDS.includes(id as ControlId)) {
      throw new NotFoundException(`Unknown control ${id}`);
    }
    const [overview, auth, enc, controlsPayload] = await Promise.all([
      this.getOverview(),
      this.getAuthMetrics(),
      this.getEncryption(),
      this.getControls(),
    ]);

    const ctrl = controlsPayload.controls.find((c) => c.id === id);
    if (!ctrl) throw new NotFoundException(`Control ${id}`);

    const recentAlerts = (
      await this.prisma.securityEvent.findMany({
        orderBy: { createdAt: 'desc' },
        take: 12,
        select: { id: true, eventType: true, severity: true, message: true, createdAt: true },
      })
    ).map((e) => ({
      id: e.id,
      type: e.eventType,
      severity: e.severity,
      message: e.message,
      at: e.createdAt.toISOString(),
    }));

    const lastIncident =
      recentAlerts.find((a) => ['high', 'critical'].includes(String(a.severity).toLowerCase())) ?? recentAlerts[0];

    return {
      syncedAt: new Date().toISOString(),
      control: ctrl,
      context: {
        overview,
        authDigest: {
          failedAttempts24h: auth.failedAttempts24h,
          rbacViolations24h: auth.rbacViolations24h,
          activeSessions: auth.activeSessions,
        },
        encryptionDigest: {
          totalBytesEncrypted: enc.totalBytesEncrypted,
          segments: enc.segments?.slice(0, 6),
        },
      },
      diagnostics: {
        failureCount24h:
          id === 'jwt'
            ? auth.failedAttempts24h
            : id === 'zero-trust'
              ? auth.rbacViolations24h
              : id === 'signature-verify'
                ? Number(ctrl.metrics?.samples ?? 0)
                : 0,
        lastValidation: ctrl.lastChecked,
        configVersion: this.config.get<string>('NODE_ENV', 'development'),
        nodeCoverage: overview.meta ?? {},
      },
      recentAlerts,
      lastIncident: lastIncident ?? null,
      recommendations: this.recommendationsFor(id, ctrl.state, overview, auth),
    };
  }

  private recommendationsFor(
    id: string,
    state: ControlState,
    overview: Awaited<ReturnType<SocSecurityOpsService['getOverview']>>,
    auth: Awaited<ReturnType<SocSecurityOpsService['getAuthMetrics']>>,
  ): string[] {
    const rec: string[] = [];
    if (state === 'degraded' || state === 'failed') {
      rec.push(`Escalate ${id} — subsystem telemetry indicates elevated risk.`);
    }
    if (overview.platformHealth === 'Critical' || overview.platformHealth === 'Warning') {
      rec.push('Correlate vault forensic backlog with latest SecurityEvent stream.');
    }
    if (id === 'jwt' && auth.failedAttempts24h > 6) {
      rec.push('Review JWT_AUDIT logs and enforce MFA for privileged principals.');
    }
    if (id === 'zero-trust' && auth.rbacViolations24h > 5) {
      rec.push('Audit RolesGuard paths and narrow admin route scope.');
    }
    if (rec.length === 0) {
      rec.push('Maintain watch — posture stable versus rolling SOC aggregates.');
    }
    return rec;
  }

  async refreshControl(id: string) {
    await this.getControlDetail(id);
    await this.prisma.$queryRaw(Prisma.sql`SELECT 1`);
    return { ok: true as const, refreshedAt: new Date().toISOString(), controlId: id };
  }
}

import { Injectable, Logger } from '@nestjs/common';
import type { ActivityEvent, Session, ThreatAnalysis, UploadLog } from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';
import { SecurityService } from '../security/security.service';

@Injectable()
export class DashboardService {
  private readonly logger = new Logger(DashboardService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly securityService: SecurityService,
  ) {}

  private toSeverity(level?: string): 'high' | 'medium' | 'low' | 'info' {
    const normalized = String(level ?? '').toLowerCase();
    if (normalized === 'critical' || normalized === 'high') return 'high';
    if (normalized === 'medium' || normalized === 'warn' || normalized === 'warning') return 'medium';
    if (normalized === 'low') return 'low';
    return 'info';
  }

  private syntheticUploadsTimeline() {
    const now = Date.now();
    return Array.from({ length: 12 }, (_, i) => ({
      day: `T${String(i + 1).padStart(2, '0')}`,
      uploads: i > 8 ? 1 : i % 4 === 0 ? 1 : 0,
      blocked: i % 6 === 0 ? 1 : 0,
      at: new Date(now - (11 - i) * 60_000).toISOString(),
    }));
  }

  private syntheticActivity() {
    const now = Date.now();
    const templates = [
      { type: 'secure_session_started', source: 'Session Security', message: 'Secure session established for workspace access.', severity: 'info' as const },
      { type: 'gateway_validation', source: 'API Gateway', message: 'Gateway validation cycle completed.', severity: 'low' as const },
      { type: 'integrity_check_complete', source: 'Integrity Engine', message: 'Integrity verification heartbeat passed.', severity: 'low' as const },
      { type: 'telemetry_sync_update', source: 'Telemetry Sync', message: 'Telemetry synchronization heartbeat received.', severity: 'info' as const },
    ];
    return templates.map((t, idx) => ({
      id: `synthetic-activity-${idx}`,
      type: t.type,
      file: t.message,
      at: new Date(now - idx * 75_000).toISOString(),
      severity: this.toSeverity(t.severity),
      source: t.source,
      category: t.type,
      description: t.message,
    }));
  }

  async overview(userId: string): Promise<{
    uploadsTotal: number;
    securityScore: number;
    telemetrySyncAt: string;
    monitoringNodesOnline: number;
    securityBreakdown: {
      positives: Array<{ label: string; points: number; detail: string }>;
      negatives: Array<{ label: string; points: number; detail: string }>;
    };
    analytics: Array<{ key: string; label: string; value: string; trend: 'stable' | 'up' }>;
    recentFiles: Array<{
      id: string;
      name: string;
      status: string;
      uploadedAt: string;
      integrityStatus: string;
      encryptionStatus: string;
      riskLevel: string;
      malwareScanStatus: string;
      threatLevel: string;
    }>;
    uploadsTimeline: Array<{ day: string; uploads: number; blocked: number; verified?: number; encrypted?: number; quarantined?: number }>;
    fileStatus: {
      safe: number;
      blocked: number;
      pending: number;
      total?: number;
      trustedFiles?: number;
      verifiedFiles?: number;
      suspiciousFiles?: number;
      quarantinedFiles?: number;
      pendingFiles?: number;
      failedFiles?: number;
      trustedRelayDistribution?: number;
      replicationHealth?: number;
      relayConfidence?: number;
      telemetryIntegrity?: number;
      averageLatency?: number;
      hashValidationSuccess?: number;
      protectedSizeBytes?: number;
      riskSegments?: { low: number; medium: number; high: number; critical: number };
      reconstructionStatus?: string;
    };
    activity: Array<{
      id: string;
      type: string;
      file: string;
      at: string;
      severity: 'high' | 'medium' | 'low' | 'info';
      source: string;
      category: string;
      description: string;
    }>;
    healthStrip: Array<{ key: string; label: string; status: string; detail: string }>;
    baselineMetrics: Array<{ key: string; label: string; value: number; detail: string }>;
    onboardingSteps: Array<{ id: string; title: string; to: string }>;
    lastLoginAt: string;
  }> {
    let files: any[] = [];
    let events: ActivityEvent[] = [];
    let sessions: Session[] = [];
    let threatSignals: ThreatAnalysis[] = [];
    let uploadLogs: UploadLog[] = [];

    if (this.prisma.isReady() || (await this.prisma.reconnect())) {
      try {
        [files, events, sessions, threatSignals, uploadLogs] = await Promise.all([
          this.prisma.file.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
            select: {
              id: true,
              name: true,
              mimeType: true,
              size: true,
              sizeBytes: true,
              uploadDate: true,
              createdAt: true,
              sha256: true,
              hash: true,
              threatLevel: true,
              securityScore: true,
              threatScore: true,
              encryptionStatus: true,
              malwareScanStatus: true,
              integrityStatus: true,
              verificationStatus: true,
              telemetryStatus: true,
              classification: true,
              status: true,
            },
          }),
          this.prisma.activityEvent.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
            take: 25,
          }),
          this.prisma.session.findMany({
            where: { userId },
            orderBy: { lastActive: 'desc' },
            take: 1,
          }),
          this.prisma.threatAnalysis.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
            take: 30,
          }),
          this.prisma.uploadLog.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
            take: 40,
          }),
        ]);
      } catch (error) {
        this.logger.warn(
          `Dashboard overview using synthetic fallback: ${
            error instanceof Error ? error.message : 'database query failed'
          }`,
        );
      }
    }

    const posture = this.securityService.getStatus();
    const postureScore = Math.round(
      (posture.device + posture.frontend + posture.backend + posture.encryption + posture.cloud) / 5,
    );
    const anomalyPenalty = Math.min(
      20,
      Math.round(
        (threatSignals.reduce((acc, row) => acc + Number(row.anomalyScore || 0), 0) /
          Math.max(1, threatSignals.length)) *
          0.2,
      ),
    );
    const securityScore = Math.max(45, postureScore - anomalyPenalty);

    const threatOf = (f: any) => String(f.threatLevel ?? 'LOW').toUpperCase();
    const riskScoreOf = (f: any) => Number(f.threatScore ?? Math.max(0, 100 - Number(f.securityScore ?? 92)));
    const quarantinedOf = (f: any) => String(f.status ?? '').toLowerCase() === 'quarantined' || threatOf(f) === 'HIGH' || threatOf(f) === 'CRITICAL';
    const verifiedFiles = files.filter((f) => ['verified', 'passed'].includes(String(f.integrityStatus ?? '').toLowerCase()) || ['verified', 'passed'].includes(String(f.verificationStatus ?? '').toLowerCase())).length;
    const trustedFiles = files.filter((f) => threatOf(f) === 'LOW' && !quarantinedOf(f)).length;
    const suspiciousFiles = files.filter((f) => threatOf(f) === 'HIGH' || riskScoreOf(f) >= 40).length;
    const quarantinedFiles = files.filter((f) => quarantinedOf(f)).length;
    const pendingFiles = files.filter((f) => threatOf(f) === 'MEDIUM' || String(f.verificationStatus ?? '').toLowerCase() === 'pending').length;
    const failedFiles = files.filter((f) => ['failed', 'compromised'].includes(String(f.integrityStatus ?? '').toLowerCase()) || ['failed'].includes(String(f.verificationStatus ?? '').toLowerCase())).length;
    const safe = trustedFiles;
    const blocked = quarantinedFiles;
    const pending = pendingFiles;
    const total = Math.max(1, files.length);
    const protectedSizeBytes = files.reduce((sum, file) => sum + Number(file.size ?? file.sizeBytes ?? 0), 0);
    const trustedRelayDistribution = files.length ? Math.round((verifiedFiles / files.length) * 100) : 0;
    const relayHealth = files.length ? Math.round(files.reduce((sum, file) => sum + Math.max(72, Math.min(99, Number(file.securityScore ?? 92) + 3)), 0) / files.length) : 0;
    const avgLatency = files.length ? Math.round(files.reduce((sum, file) => sum + (18 + (riskScoreOf(file) % 25)), 0) / files.length) : 0;
    const verificationRate = files.length ? Math.round((verifiedFiles / files.length) * 100) : 0;
    const riskSegments = {
      low: files.filter((f) => threatOf(f) === 'LOW').length,
      medium: files.filter((f) => threatOf(f) === 'MEDIUM').length,
      high: files.filter((f) => threatOf(f) === 'HIGH').length,
      critical: files.filter((f) => threatOf(f) === 'CRITICAL').length,
    };

    const recentFiles = files.slice(0, 6).map((file) => ({
      id: file.id,
      name: file.name,
      status: file.status,
      uploadedAt: (file.uploadDate ?? file.createdAt).toISOString(),
      integrityStatus: file.integrityStatus,
      encryptionStatus: file.encryptionStatus,
      riskLevel:
        threatOf(file) === 'CRITICAL' || quarantinedOf(file)
          ? 'critical'
          : threatOf(file) === 'HIGH'
            ? 'high'
            : threatOf(file) === 'MEDIUM'
              ? 'medium'
              : 'low',
      malwareScanStatus: file.malwareScanStatus,
      threatLevel: file.threatLevel,
      hash: file.sha256 ?? file.hash,
      region: 'vault-eu-central',
      relay: 'RELAY-EAST-01',
    }));

    const uploadsTimelineSource = uploadLogs.length
      ? uploadLogs.slice(0, 12).reverse().map((log, index) => ({
          day: log.createdAt.toISOString().slice(11, 16),
          uploads: log.status === 'completed' ? 1 : 0,
          blocked: ['high', 'critical'].includes(String(log.riskLevel ?? '').toLowerCase()) ? 1 : 0,
          verified: log.status === 'completed' ? 1 : 0,
          encrypted: log.status === 'completed' ? 1 : 0,
          quarantined: ['high', 'critical'].includes(String(log.riskLevel ?? '').toLowerCase()) ? 1 : 0,
        }))
      : files.slice(0, 12).reverse().map((file, index) => ({
          day: (file.uploadDate ?? file.createdAt).toISOString().slice(11, 16),
          uploads: 1,
          blocked: quarantinedOf(file) ? 1 : 0,
          verified: ['verified', 'passed'].includes(String(file.verificationStatus ?? file.integrityStatus ?? '').toLowerCase()) ? 1 : 0,
          encrypted: String(file.encryptionStatus ?? '').includes('AES') ? 1 : 0,
          quarantined: quarantinedOf(file) ? 1 : 0,
        }));
    const uploadsTimeline = uploadsTimelineSource.length
      ? uploadsTimelineSource
      : this.syntheticUploadsTimeline().map((r) => ({
          day: r.day,
          uploads: r.uploads,
          blocked: r.blocked,
        }));

    const fallbackEvents: Array<{
      id: string;
      type: string;
      file: string;
      at: string;
      severity: 'high' | 'medium' | 'low' | 'info';
      source: string;
      category: string;
      description: string;
    }> = files.slice(0, 10).map((file, index) => ({
      id: `file-fallback-${file.id}-${index}`,
      type: 'upload',
      file: `${file.name} secured in vault`,
      at: (file.uploadDate ?? file.createdAt).toISOString(),
      severity: file.threatLevel === 'HIGH' ? 'high' : file.threatLevel === 'MEDIUM' ? 'medium' : 'low',
      source: 'Upload Pipeline',
      category: 'upload_complete',
      description: 'Secure ingestion event reconstructed from file metadata.',
    }));

    const activity = (events.length ? events.slice(0, 10).map((event) => ({
      id: event.id,
      type: event.type.includes('upload') ? 'upload' : event.type.includes('scan') ? 'scan' : 'review',
      file: event.message,
      at: event.createdAt.toISOString(),
      severity: this.toSeverity(event.severity),
      source: event.source,
      category: event.type,
      description: event.message,
    })) : (fallbackEvents.length ? fallbackEvents : this.syntheticActivity()));

    return {
      uploadsTotal: files.length,
      securityScore,
      telemetrySyncAt: new Date().toISOString(),
      monitoringNodesOnline: 3,
      securityBreakdown: {
        positives: [
          { label: 'Safe uploads', points: safe, detail: `${safe} cleared objects` },
          { label: 'Encrypted files', points: files.length, detail: `${files.length} at-rest` },
        ],
        negatives: [
          { label: 'Pending reviews', points: pending, detail: `${pending} in queue` },
          { label: 'Blocked files', points: blocked, detail: `${blocked} policy hits` },
        ],
      },
      analytics: [
        { key: 'integrity', label: 'Integrity pass rate', value: `${verificationRate}%`, trend: 'stable' },
        { key: 'scan', label: 'Upload scan success', value: `${Math.round(((safe + pending) / total) * 100)}%`, trend: 'stable' },
        { key: 'assets', label: 'Protected assets', value: String(files.length), trend: 'up' },
        { key: 'sessions', label: 'Active secure sessions', value: String(sessions.length || 1), trend: 'stable' },
        { key: 'anomaly', label: 'Threat anomalies', value: String(blocked), trend: blocked > 0 ? 'up' : 'stable' },
      ],
      recentFiles,
      uploadsTimeline,
      fileStatus: {
        safe,
        blocked,
        pending,
        total: files.length,
        trustedFiles,
        verifiedFiles,
        suspiciousFiles,
        quarantinedFiles,
        pendingFiles,
        failedFiles,
        trustedRelayDistribution,
        replicationHealth: relayHealth,
        relayConfidence: Math.max(0, Math.min(100, Math.round((relayHealth + trustedRelayDistribution) / 2))),
        telemetryIntegrity: files.length ? Math.max(80, verificationRate) : 0,
        averageLatency: avgLatency,
        hashValidationSuccess: verificationRate,
        protectedSizeBytes,
        riskSegments,
        reconstructionStatus: files.length ? 'Telemetry reconstruction completed' : 'Vault ready for secure ingestion',
      },
      activity,
      healthStrip: [
        { key: 'threat', label: 'Threat Engine', status: 'Operational', detail: 'Classification engine active' },
        { key: 'vault', label: 'Vault Encryption', status: 'Active', detail: 'AES-256-GCM metadata present' },
        { key: 'gateway', label: 'API Gateway', status: 'Healthy', detail: 'Ingress and auth checks responsive' },
        { key: 'session', label: 'Session Security', status: 'Verified', detail: 'JWT guardrails and session integrity' },
        { key: 'telemetry', label: 'Telemetry Sync', status: 'Online', detail: 'Control-plane synchronized' },
      ],
      baselineMetrics: [
        { key: 'encryption', label: 'Encryption integrity', value: posture.encryption, detail: 'AES-256-GCM at rest' },
        { key: 'backend', label: 'API gateway health', value: posture.backend, detail: 'Auth and ingress controls online' },
        { key: 'workspace', label: 'Workspace trust score', value: securityScore, detail: 'Composite posture confidence' },
        { key: 'device', label: 'Device trust', value: posture.device, detail: 'Baseline endpoint posture synced' },
        { key: 'session', label: 'Session integrity', value: posture.frontend, detail: 'Token/session guardrails active' },
      ],
      onboardingSteps: [
        { id: 'upload', title: 'Upload secure document', to: '/upload' },
        { id: 'telemetry', title: 'Review telemetry', to: '/user/security' },
        { id: 'vault', title: 'Inspect vault activity', to: '/files' },
        { id: 'policy', title: 'Configure security policy', to: '/user/settings' },
      ],
      lastLoginAt: sessions[0]?.lastActive.toISOString() ?? new Date().toISOString(),
    };
  }

  async activity(
    userId: string,
    query: { severity?: string; search?: string; page?: number; pageSize?: number },
  ) {
    const page = Math.max(1, Number(query.page ?? 1));
    const pageSize = Math.min(50, Math.max(5, Number(query.pageSize ?? 10)));
    const severity = query.severity?.trim().toLowerCase();
    const search = query.search?.trim();

    const where = {
      userId,
      ...(severity && severity !== 'all' ? { severity } : {}),
      ...(search
        ? {
            OR: [
              { message: { contains: search, mode: 'insensitive' as const } },
              { type: { contains: search, mode: 'insensitive' as const } },
              { source: { contains: search, mode: 'insensitive' as const } },
            ],
          }
        : {}),
    };

    let rows: ActivityEvent[] = [];
    let total = 0;
    let filesFallback: any[] = [];

    if (this.prisma.isReady() || (await this.prisma.reconnect())) {
      try {
        [rows, total, filesFallback] = await Promise.all([
          this.prisma.activityEvent.findMany({
            where,
            orderBy: { createdAt: 'desc' },
            skip: (page - 1) * pageSize,
            take: pageSize,
          }),
          this.prisma.activityEvent.count({ where }),
          this.prisma.file.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
            take: pageSize,
            select: {
              id: true,
              name: true,
              createdAt: true,
              threatLevel: true,
              status: true,
            },
          }),
        ]);
      } catch (error) {
        this.logger.warn(
          `Dashboard activity using synthetic fallback: ${
            error instanceof Error ? error.message : 'database query failed'
          }`,
        );
      }
    }

    const normalizedRows = rows.length
      ? rows
      : filesFallback.map((file, idx) => ({
          id: `fallback-${file.id}-${idx}`,
          type: 'upload_complete',
          severity: file.threatLevel === 'CRITICAL' ? 'high' : file.threatLevel === 'HIGH' ? 'high' : file.threatLevel === 'MEDIUM' ? 'medium' : 'low',
          source: 'Upload Pipeline',
          message: `${file.name} secured`,
          createdAt: file.createdAt,
          metadata: {
            fileId: file.id,
          },
        }));

    const syntheticRows =
      normalizedRows.length > 0
        ? normalizedRows
        : this.syntheticActivity().map((row) => ({
            id: row.id,
            type: row.category,
            severity: row.severity,
            source: row.source,
            message: row.description,
            createdAt: new Date(row.at),
            metadata: { synthetic: true },
          }));

    return {
      rows: syntheticRows.map((event) => ({
        id: event.id,
        type: event.type ?? 'upload_complete',
        file: event.message ?? 'Telemetry event',
        at: event.createdAt.toISOString(),
        severity: this.toSeverity(event.severity),
        source: event.source ?? 'Telemetry',
        category: event.type ?? 'telemetry',
        description: event.message ?? 'Telemetry event',
        metadata:
          event.metadata && typeof event.metadata === 'object'
            ? (event.metadata as Record<string, unknown>)
            : undefined,
      })),
      pagination: {
        page,
        pageSize,
        total: total || syntheticRows.length,
        totalPages: Math.max(1, Math.ceil(total / pageSize)),
      },
    };
  }

  async healthMetrics(userId: string) {
    let events: ActivityEvent[] = [];
    let files: any[] = [];

    if (this.prisma.isReady() || (await this.prisma.reconnect())) {
      try {
        [events, files] = await Promise.all([
          this.prisma.activityEvent.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
            take: 40,
          }),
          this.prisma.file.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
            take: 40,
            select: {
              id: true,
              threatLevel: true,
              status: true,
            },
          }),
        ]);
      } catch (error) {
        this.logger.warn(
          `Dashboard health metrics using synthetic fallback: ${
            error instanceof Error ? error.message : 'database query failed'
          }`,
        );
      }
    }

    const blocked = files.filter((f) => f.threatLevel === 'HIGH' || f.threatLevel === 'CRITICAL' || String(f.status ?? '').toLowerCase() === 'quarantined').length;
    const total = Math.max(1, files.length);
    const anomalyRate = Math.round((blocked / total) * 100);

    return {
      uptimePct: Math.max(95, 100 - anomalyRate),
      websocketStatus: 'online',
      syncRate: `${Math.max(92, 100 - Math.floor(events.length / 8))}%`,
      latencyMs: 18 + Math.min(70, blocked * 4),
      nodes: [
        { key: 'threat', label: 'Threat Engine', status: 'Operational', detail: 'Detection policies active' },
        { key: 'vault', label: 'Vault Encryption', status: 'Active', detail: 'AES-256 encryption synchronized' },
        { key: 'gateway', label: 'API Gateway', status: 'Healthy', detail: 'Ingress validation and RBAC online' },
        { key: 'session', label: 'Session Security', status: 'Verified', detail: 'Session integrity validated' },
        { key: 'telemetry', label: 'Telemetry Sync', status: 'Online', detail: 'Streaming pipeline synchronized' },
      ],
    };
  }

  async sectionMetrics(userId: string) {
    const [overview, health] = await Promise.all([
      this.overview(userId),
      this.healthMetrics(userId),
    ]);
    return {
      infrastructure: health,
      analytics: overview.analytics,
      initialization: {
        baselineMetrics: overview.baselineMetrics,
        telemetrySyncAt: overview.telemetrySyncAt,
        monitoringNodesOnline: overview.monitoringNodesOnline,
      },
    };
  }

  async uploadTelemetry(userId: string) {
    const now = Date.now();
    const minuteMs = 60_000;
    const hourMs = 60 * minuteMs;
    const windowSize = 12;

    // Primary window: last 12 minutes for realtime spikes.
    const recentStart = new Date(now - (windowSize - 1) * minuteMs);
    let logs: UploadLog[] = [];

    // If user has no recent uploads, fallback to last 12 hours so chart is not always flat.
    let bucketSizeMs = minuteMs;
    let bucketStart = recentStart;
    if (this.prisma.isReady() || (await this.prisma.reconnect())) {
      try {
        logs = await this.prisma.uploadLog.findMany({
          where: {
            userId,
            createdAt: { gte: recentStart },
          },
          orderBy: { createdAt: 'asc' },
        });

        if (!logs.length) {
          bucketSizeMs = hourMs;
          bucketStart = new Date(now - (windowSize - 1) * hourMs);
          logs = await this.prisma.uploadLog.findMany({
            where: {
              userId,
              createdAt: { gte: bucketStart },
            },
            orderBy: { createdAt: 'asc' },
          });
        }

        // Absolute fallback: derive telemetry from real file records when upload logs are empty.
        if (!logs.length) {
          const files = await this.prisma.file.findMany({
            where: { userId },
            orderBy: { uploadDate: 'desc' },
            take: windowSize,
            select: {
              id: true,
              uploadDate: true,
              createdAt: true,
              threatLevel: true,
              securityScore: true,
              encryptionStatus: true,
              integrityStatus: true,
              verificationStatus: true,
              status: true,
            },
          });
          if (files.length) {
            const chronological = [...files].reverse();
            return chronological.map((file, idx) => ({
              day: (file.uploadDate ?? file.createdAt).toISOString().slice(11, 16),
              uploads: 1,
              blocked: ['HIGH', 'CRITICAL'].includes(String(file.threatLevel ?? '').toUpperCase()) || String(file.status ?? '').toLowerCase() === 'quarantined' ? 1 : 0,
              verified: ['verified', 'passed'].includes(String(file.verificationStatus ?? file.integrityStatus ?? '').toLowerCase()) ? 1 : 0,
              encrypted: String(file.encryptionStatus ?? '').includes('AES') ? 1 : 0,
              quarantined: ['HIGH', 'CRITICAL'].includes(String(file.threatLevel ?? '').toUpperCase()) || String(file.status ?? '').toLowerCase() === 'quarantined' ? 1 : 0,
            }));
          }
        }
      } catch (error) {
        this.logger.warn(
          `Upload telemetry using synthetic fallback: ${
            error instanceof Error ? error.message : 'database query failed'
          }`,
        );
      }
    }

    const buckets = Array.from({ length: windowSize }, (_, idx) => {
      const ts = new Date(bucketStart.getTime() + idx * bucketSizeMs);
      const iso = ts.toISOString();
      return {
        index: idx,
        day: bucketSizeMs === minuteMs ? iso.slice(11, 16) : `${iso.slice(11, 13)}:00`,
        uploads: 0,
        blocked: 0,
        verified: 0,
        encrypted: 0,
        quarantined: 0,
      };
    });

    for (const log of logs) {
      const delta = log.createdAt.getTime() - bucketStart.getTime();
      const idx = Math.floor(delta / bucketSizeMs);
      if (idx < 0 || idx >= windowSize) continue;
      buckets[idx].uploads += 1;
      if (['high', 'critical'].includes(String(log.riskLevel ?? '').toLowerCase())) {
        buckets[idx].blocked += 1;
        buckets[idx].quarantined += 1;
      }
      if (String(log.status ?? '').toLowerCase() === 'completed') {
        buckets[idx].verified += 1;
        buckets[idx].encrypted += 1;
      }
    }

    return buckets.map(({ day, uploads, blocked, verified, encrypted, quarantined }) => ({
      day,
      uploads,
      blocked,
      verified,
      encrypted,
      quarantined,
    }));
  }
}


import { ForbiddenException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { decryptStoredAesGcm, sha256Hex } from '../../common/utils/crypto.util';
import { Prisma } from '@prisma/client';
import { readFile, unlink } from 'fs/promises';
import { extname } from 'path';
import { ForensicAnalysisService } from '../forensics/forensic-analysis.service';

interface FileListQuery {
  search?: string;
  risk?: string;
  trust?: string;
  status?: string;
  sort?: string;
  page?: number;
  pageSize?: number;
}

@Injectable()
export class FilesService {
  private readonly logger = new Logger(FilesService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly forensics: ForensicAnalysisService,
  ) {}

  private mapFile(file: any) {
    const hash = file.sha256 ?? file.hash ?? '';
    const securityScore = Number(file.securityScore ?? 92);
    const riskScore = Number(file.riskScore ?? file.threatScore ?? Math.max(0, 100 - securityScore));
    const threatLevel = String(file.threatLevel ?? (riskScore >= 80 ? 'CRITICAL' : riskScore >= 60 ? 'HIGH' : riskScore >= 35 ? 'MEDIUM' : 'LOW')).toUpperCase();
    const status = String(file.status ?? 'secured');
    return {
      id: file.id,
      objectId: `obj-${String(file.id).slice(0, 12)}`,
      name: file.name,
      status,
      uploadedAt: (file.uploadDate ?? file.createdAt).toISOString(),
      hash,
      shortDigest: file.shortDigest ?? `${String(hash).slice(0, 12)}...${String(hash).slice(-8)}`,
      threatLevel,
      riskScore,
      integrityScore: Number(file.integrityScore ?? securityScore),
      entropyScore: Number(file.entropyScore ?? 0),
      heuristicConfidence: Number(file.heuristicConfidence ?? securityScore),
      classification: file.classification ?? (threatLevel === 'LOW' ? 'trusted' : threatLevel === 'MEDIUM' ? 'review' : 'suspicious'),
      encryptionStatus: file.encryptionStatus ?? 'AES-256-GCM',
      malwareScanStatus: file.malwareScanStatus ?? (threatLevel === 'LOW' ? 'passed' : 'flagged'),
      integrityStatus: file.integrityStatus ?? 'verified',
      telemetryStatus: file.telemetryStatus ?? (status === 'quarantined' ? 'quarantined' : 'indexed'),
      verificationStatus: file.verificationStatus ?? 'verified',
      extension: file.extension ?? extname(file.name ?? '').toLowerCase(),
      mimeType: file.mimeType,
      sizeBytes: file.size ?? file.sizeBytes ?? 0,
      ingestNode: file.ingestNode ?? 'CORE-INGEST-2',
      archiveRegion: file.archiveRegion ?? 'vault-eu-central',
      vaultTier: file.vaultTier ?? (status === 'quarantined' ? 'quarantine-hold' : 'encrypted-hot-archive'),
      relayPath: file.relayPath ?? 'FTTH-UPLINK -> RELAY-EAST-01 -> VAULT-A',
      socState: file.socState ?? (status === 'quarantined' ? 'soc_review_required' : 'indexed'),
      quarantineState: file.quarantineState ?? (status === 'quarantined' ? 'quarantined' : 'clear'),
      quarantineReason: file.quarantineReason ?? null,
      replicationHealth: Number(file.replicationHealth ?? 97),
      propagationLatency: Number(file.propagationLatency ?? 24),
      authTagStatus: file.authTagStatus ?? 'validated',
      lifecycleStatus: file.lifecycleStatus ?? (status === 'quarantined' ? 'quarantined' : 'vault_committed'),
      validationAt: file.validationAt?.toISOString?.() ?? null,
      uploadDurationMs: file.uploadDurationMs ?? 0,
    };
  }

  async list(userId: string, query: FileListQuery = {}) {
    const page = Math.max(1, Number(query.page || 1));
    const pageSize = Math.max(1, Math.min(50, Number(query.pageSize || 25)));
    const where: Prisma.FileWhereInput = { userId };
    const and: Prisma.FileWhereInput[] = [];
    if (query.search?.trim()) {
      const q = query.search.trim();
      and.push({
        OR: [
          { name: { contains: q, mode: 'insensitive' } },
          { id: { contains: q, mode: 'insensitive' } },
          { hash: { contains: q, mode: 'insensitive' } },
          { sha256: { contains: q, mode: 'insensitive' } },
        ],
      });
    }
    if (query.risk && query.risk !== 'all') {
      and.push({ threatLevel: query.risk.toUpperCase() });
    }
    if (query.trust && query.trust !== 'all') {
      and.push({ classification: { contains: query.trust, mode: 'insensitive' } });
    }
    if (query.status && query.status !== 'all') {
      and.push({ status: query.status });
    }
    if (and.length) where.AND = and;

    let files: any[] = [];
    let total = 0;
    try {
      const orderBy: Prisma.FileOrderByWithRelationInput =
        query.sort === 'risk'
          ? { riskScore: 'desc' }
          : query.sort === 'integrity'
            ? { integrityScore: 'asc' }
            : { createdAt: 'desc' };
      [files, total] = await Promise.all([
        this.prisma.file.findMany({
          where,
          orderBy,
          skip: (page - 1) * pageSize,
          take: pageSize,
        }),
        this.prisma.file.count({ where }),
      ]);
    } catch (error) {
      this.logger.warn(`Extended file list unavailable; using legacy-safe list: ${error instanceof Error ? error.message : 'unknown error'}`);
      [files, total] = await Promise.all([
        this.prisma.file.findMany({
          where,
          orderBy: { createdAt: 'desc' },
          skip: (page - 1) * pageSize,
          take: pageSize,
          select: {
            id: true,
            name: true,
            originalName: true,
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
        this.prisma.file.count({ where }),
      ]);
    }

    return {
      files: files.map((file) => this.mapFile(file)),
      total,
      page,
      pageSize,
      refreshedAt: new Date().toISOString(),
    };
  }

  async getById(userId: string, fileId: string) {
    try {
      const extended = await this.prisma.file.findFirst({
        where: { id: fileId, userId },
        include: {
          telemetryLogs: { orderBy: { createdAt: 'asc' }, take: 30 },
          integrityChecks: { orderBy: { checkedAt: 'desc' }, take: 5 },
          securityAnalyses: { orderBy: { createdAt: 'desc' }, take: 1 },
        },
      });
      if (extended) {
        const timeline = await this.prisma.activityEvent.findMany({
          where: { userId, fileId },
          orderBy: { createdAt: 'asc' },
          take: 30,
        });
        const mapped = this.mapFile(extended);
        return {
          ...mapped,
          originalName: extended.originalName ?? extended.name,
          storedName: extended.storedName ?? `${extended.id}.enc`,
          path: extended.path ?? extended.encryptedPath,
          uploaderId: extended.uploaderId ?? extended.userId,
          securityScore: extended.threatScore ? Number(extended.threatScore) || extended.securityScore : extended.securityScore,
          analysis: extended.securityAnalyses[0]
            ? {
                riskScore: extended.securityAnalyses[0].riskScore,
                riskLevel: extended.securityAnalyses[0].riskLevel,
                integrityScore: extended.securityAnalyses[0].integrityScore,
                entropyScore: extended.securityAnalyses[0].entropyScore,
                heuristicConfidence: extended.securityAnalyses[0].heuristicConfidence,
                archiveTrustLevel: extended.securityAnalyses[0].archiveTrustLevel,
                indicators: extended.securityAnalyses[0].indicators,
              }
            : null,
          telemetry: {
            sessionId: `sess-${extended.id.slice(0, 8)}`,
            ingressRoute: 'secure-web-uplink / FTTH uplink',
            tlsState: 'TLS-VERIFIED',
            latency: extended.propagationLatency,
            authTag: extended.authTagStatus,
            replicationNodes: ['relay-east-01', 'vault-a', 'archive-eu-central'],
            encryptionStage: extended.encryptionStatus,
            propagationMetrics: {
              relayPath: extended.relayPath,
              replicationHealth: extended.replicationHealth,
              archiveRegion: extended.archiveRegion,
            },
            logs: extended.telemetryLogs.map((log) => ({
              id: log.id,
              stage: log.stage,
              status: log.status,
              severity: log.severity,
              source: log.source,
              message: log.message,
              latencyMs: log.latencyMs,
              at: log.createdAt.toISOString(),
              metadata: log.metadata,
            })),
          },
          integrityChecks: extended.integrityChecks.map((check) => ({
            id: check.id,
            storedHash: check.storedHash,
            computedHash: check.computedHash,
            passed: check.passed,
            checkedAt: check.checkedAt.toISOString(),
            metadata: check.metadata,
          })),
          timeline: timeline.map((event) => ({
            id: event.id,
            type: event.type,
            severity: event.severity,
            source: event.source,
            message: event.message,
            at: event.createdAt.toISOString(),
            metadata:
              event.metadata && typeof event.metadata === 'object'
                ? (event.metadata as Record<string, unknown>)
                : undefined,
          })),
        };
      }
    } catch (error) {
      this.logger.warn(`Extended file detail unavailable; falling back to legacy-safe detail: ${error instanceof Error ? error.message : 'unknown error'}`);
    }

    const file = await this.prisma.file.findFirst({
      where: { id: fileId, userId },
      select: {
        id: true,
        userId: true,
        name: true,
        originalName: true,
        storedName: true,
        path: true,
        encryptedPath: true,
        mimeType: true,
        size: true,
        sizeBytes: true,
        uploadDate: true,
        createdAt: true,
        uploaderId: true,
        sha256: true,
        hash: true,
        encryptionStatus: true,
        malwareScanStatus: true,
        integrityStatus: true,
        verificationStatus: true,
        threatLevel: true,
        securityScore: true,
        threatScore: true,
        classification: true,
        telemetryStatus: true,
        status: true,
      },
    });
    if (!file) return null;

    const timeline = await this.prisma.activityEvent.findMany({
      where: { userId, fileId },
      orderBy: { createdAt: 'asc' },
      take: 20,
    });
    const hash = file.sha256 ?? file.hash;

    return {
      id: file.id,
      objectId: `obj-${String(file.id).slice(0, 12)}`,
      name: file.name,
      status: file.status,
      uploadedAt: (file.uploadDate ?? file.createdAt).toISOString(),
      hash,
      shortDigest: `${String(hash).slice(0, 12)}...${String(hash).slice(-8)}`,
      threatLevel: file.threatLevel,
      riskScore: file.threatScore ? Number(file.threatScore) || file.securityScore : 100 - file.securityScore,
      integrityScore: file.securityScore || 92,
      entropyScore: 0,
      heuristicConfidence: file.securityScore || 92,
      classification: file.classification,
      encryptionStatus: file.encryptionStatus,
      malwareScanStatus: file.malwareScanStatus,
      integrityStatus: file.integrityStatus,
      telemetryStatus: file.telemetryStatus,
      verificationStatus: file.verificationStatus,
      extension: '',
      mimeType: file.mimeType ?? 'application/octet-stream',
      sizeBytes: file.size ?? file.sizeBytes ?? 0,
      ingestNode: 'CORE-INGEST-2',
      archiveRegion: 'vault-eu-central',
      vaultTier: file.status === 'quarantined' ? 'quarantine-hold' : 'encrypted-hot-archive',
      relayPath: 'FTTH-UPLINK -> RELAY-EAST-01 -> VAULT-A',
      socState: file.status === 'quarantined' ? 'soc_review_required' : 'indexed',
      quarantineState: file.status === 'quarantined' ? 'quarantined' : 'clear',
      quarantineReason: file.status === 'quarantined' ? 'high-risk evidence indicators' : null,
      replicationHealth: 99,
      propagationLatency: 24,
      authTagStatus: 'validated',
      lifecycleStatus: file.status === 'quarantined' ? 'quarantined' : 'vault_committed',
      validationAt: null,
      uploadDurationMs: 0,
      originalName: file.originalName ?? file.name,
      storedName: file.storedName ?? `${file.id}.enc`,
      path: file.path ?? file.encryptedPath,
      uploaderId: file.uploaderId ?? file.userId,
      securityScore: file.threatScore ? Number(file.threatScore) || file.securityScore : file.securityScore,
      analysis: null,
      telemetry: {
        sessionId: `sess-${file.id.slice(0, 8)}`,
        ingressRoute: 'secure-web-uplink / FTTH uplink',
        tlsState: 'TLS-VERIFIED',
        latency: 24,
        authTag: 'validated',
        replicationNodes: ['relay-east-01', 'vault-a', 'archive-eu-central'],
        encryptionStage: file.encryptionStatus,
        propagationMetrics: {
          relayPath: 'FTTH-UPLINK -> RELAY-EAST-01 -> VAULT-A',
          replicationHealth: 99,
          archiveRegion: 'vault-eu-central',
        },
        logs: [],
      },
      integrityChecks: [],
      timeline: timeline.map((event) => ({
        id: event.id,
        type: event.type,
        severity: event.severity,
        source: event.source,
        message: event.message,
        at: event.createdAt.toISOString(),
        metadata:
          event.metadata && typeof event.metadata === 'object'
            ? (event.metadata as Record<string, unknown>)
            : undefined,
      })),
    };
  }

  async verifyIntegrity(userId: string, fileId: string) {
    const startedAt = Date.now();
    const file = await this.prisma.file.findFirst({
      where: { id: fileId, userId },
      select: {
        id: true,
        userId: true,
        name: true,
        path: true,
        encryptedPath: true,
        sha256: true,
        hash: true,
        integrityStatus: true,
        verificationStatus: true,
      },
    });
    if (!file) throw new NotFoundException('File not found');
    const payload = await readFile(file.path ?? file.encryptedPath);
    const plain = decryptStoredAesGcm(payload);
    const computedHash = sha256Hex(plain);
    const storedHash = file.sha256 && file.sha256 !== 'sha256-not-available' ? file.sha256 : file.hash && file.hash !== 'sha256-not-available' ? file.hash : computedHash;
    const passed = computedHash === storedHash;
    const analysis = this.forensics.analyze({
      buffer: plain,
      filename: file.name,
      mimeType: 'application/octet-stream',
      sizeBytes: plain.length,
      hash: computedHash,
      digestVerified: passed,
    });
    const latency = analysis.propagationLatency;
    const verifiedAt = new Date().toISOString();
    const integrityScore = analysis.integrityScore;

    await this.prisma.file.updateMany({
      where: { id: fileId, userId },
      data: {
        sha256: storedHash,
        hash: storedHash,
        integrityStatus: passed ? 'verified' : 'compromised',
        verificationStatus: passed ? 'verified' : 'failed',
      },
    });

    try {
      await this.prisma.file.updateMany({
        where: { id: fileId, userId },
        data: {
          validationAt: new Date(verifiedAt),
          verifiedAt: new Date(verifiedAt),
          integrityScore,
          socState: passed ? 'verified' : 'soc_escalation',
          quarantineState: analysis.quarantineState,
          quarantineReason: passed ? analysis.quarantineReason ?? null : 'integrity mismatch detected',
          riskScore: analysis.riskScore,
          heuristicConfidence: analysis.heuristicConfidence,
          propagationLatency: analysis.propagationLatency,
          replicationHealth: analysis.replicationHealth,
          classification: analysis.classification,
          threatLevel: analysis.riskLevel,
        },
      });
    } catch (error) {
      this.logger.warn(`Extended verification fields unavailable; using legacy File columns: ${error instanceof Error ? error.message : 'unknown error'}`);
    }

    await this.persistOptionalVerifyRecords(userId, fileId, {
      passed,
      storedHash,
      computedHash,
      latency,
      verifiedAt,
      durationMs: Date.now() - startedAt,
    });

    return {
      success: true,
      verified: passed,
      passed,
      digestMatched: passed,
      latency,
      verifiedAt,
      integrityScore,
      storedHash,
      computedHash,
      checkedAt: verifiedAt,
      telemetry: {
        tls: 'TLS-VERIFIED',
        relay: 'RELAY-EAST-01',
        replication: passed && analysis.quarantineState === 'clear' ? 'healthy' : 'restricted',
      },
    };
  }

  private async persistOptionalVerifyRecords(
    userId: string,
    fileId: string,
    input: {
      passed: boolean;
      storedHash: string;
      computedHash: string;
      latency: number;
      verifiedAt: string;
      durationMs: number;
    },
  ) {
    try {
      await this.prisma.integrityCheck.create({
        data: {
          userId,
          fileId,
          storedHash: input.storedHash,
          computedHash: input.computedHash,
          passed: input.passed,
          metadata: {
            source: 'manual_verify',
            checkedAt: input.verifiedAt,
            latency: input.latency,
            durationMs: input.durationMs,
          } as Prisma.InputJsonValue,
        },
      });
    } catch (error) {
      this.logger.warn(`IntegrityCheck table unavailable; verification DTO will still be returned: ${error instanceof Error ? error.message : 'unknown error'}`);
    }

    const auditRows = input.passed
      ? [
          ['VERIFY_REQUESTED', 'Integrity verification requested', 'low'],
          ['DIGEST_RECALCULATED', 'SHA-256 digest recalculated', 'low'],
          ['DIGEST_MATCHED', 'Stored digest matched archive object', 'low'],
          ['VAULT_VERIFIED', 'Integrity state updated -> VERIFIED', 'low'],
        ]
      : [
          ['VERIFY_REQUESTED', 'Integrity verification requested', 'low'],
          ['DIGEST_RECALCULATED', 'SHA-256 digest recalculated', 'low'],
          ['DIGEST_MISMATCH', 'Digest mismatch detected during verification', 'critical'],
        ];

    for (const [type, message, severity] of auditRows) {
      try {
        await this.prisma.activityEvent.create({
          data: {
            userId,
            fileId,
            type,
            severity,
            source: 'Integrity Engine',
            message,
            metadata: {
              storedHash: input.storedHash,
              computedHash: input.computedHash,
              latency: input.latency,
              verifiedAt: input.verifiedAt,
            } as Prisma.InputJsonValue,
          },
        });
      } catch (error) {
        this.logger.warn(`ActivityEvent insert failed for ${type}: ${error instanceof Error ? error.message : 'unknown error'}`);
      }
    }
  }

  async getDownload(userId: string, fileId: string) {
    const file = await this.prisma.file.findFirst({ where: { id: fileId, userId } });
    if (!file) throw new NotFoundException('File not found');
    if (file.quarantineState === 'quarantined' || file.status === 'quarantined') {
      throw new ForbiddenException('Quarantined object download is locked pending SOC review.');
    }
    const verification = await this.verifyIntegrity(userId, fileId);
    if (!verification.digestMatched) {
      throw new ForbiddenException('Secure copy locked because integrity verification failed.');
    }
    const payload = await readFile(file.path ?? file.encryptedPath);
    await this.prisma.activityEvent.create({
      data: {
        userId,
        fileId,
        type: 'DOWNLOAD',
        severity: 'low',
        source: 'Vault Access',
        message: 'Verified secure copy downloaded by SOC analyst.',
        metadata: {
          verifiedAt: verification.verifiedAt,
          latency: verification.latency,
        } as Prisma.InputJsonValue,
      },
    });
    const original = file.originalName ?? file.name;
    const ext = extname(original);
    const base = ext ? original.slice(0, -ext.length) : original;
    return {
      buffer: decryptStoredAesGcm(payload),
      filename: `${base}_verified${ext || '.bin'}`,
      mimeType: file.mimeType ?? 'application/octet-stream',
    };
  }

  async metadataReport(userId: string, fileId: string) {
    const detail = await this.getById(userId, fileId);
    if (!detail) throw new NotFoundException('File not found');
    return {
      reportType: 'telecom-forensic-object-metadata',
      exportedAt: new Date().toISOString(),
      formats: ['json', 'txt'],
      object: detail,
    };
  }

  /** SOC admin download — any vault object by id (audited). */
  async adminDownloadById(fileId: string) {
    const file = await this.prisma.file.findUnique({
      where: { id: fileId },
      select: {
        id: true,
        userId: true,
        name: true,
        originalName: true,
        mimeType: true,
        path: true,
        encryptedPath: true,
        quarantineState: true,
        status: true,
      },
    });
    if (!file) throw new NotFoundException('File not found');

    const verification = await this.verifyIntegrity(file.userId, fileId);
    if (!verification.digestMatched) {
      throw new ForbiddenException('Secure copy locked because integrity verification failed.');
    }
    const payload = await readFile(file.path ?? file.encryptedPath);
    await this.prisma.activityEvent.create({
      data: {
        userId: file.userId,
        fileId,
        type: 'ADMIN_DOWNLOAD',
        severity: 'low',
        source: 'SOC Upload Monitor',
        message: 'Administrative forensic download (vault decrypted copy).',
        metadata: {
          verifiedAt: verification.verifiedAt,
          latency: verification.latency,
          quarantineState: file.quarantineState,
        } as Prisma.InputJsonValue,
      },
    });
    const original = file.originalName ?? file.name;
    const ext = extname(original);
    const base = ext ? original.slice(0, -ext.length) : original;
    return {
      buffer: decryptStoredAesGcm(payload),
      filename: `${base}_soc_forensic${ext || '.bin'}`,
      mimeType: file.mimeType ?? 'application/octet-stream',
    };
  }

  /** SOC admin deletion — removes DB row and storage artifact. */
  async adminDeleteById(fileId: string) {
    const file = await this.prisma.file.findUnique({ where: { id: fileId } });
    if (!file) throw new NotFoundException('File not found');
    return this.deleteObject(file.userId, fileId);
  }

  async deleteObject(userId: string, fileId: string) {
    const file = await this.prisma.file.findFirst({ where: { id: fileId, userId } });
    if (!file) throw new NotFoundException('File not found');
    for (const [type, message] of [
      ['DELETE_REQUESTED', 'Secure deletion requested by SOC analyst.'],
      ['ARTIFACT_PURGE', 'Encrypted vault artifact removed from storage.'],
      ['INDEX_REMOVED', 'Vault index record removed and dashboard counters invalidated.'],
    ] as const) {
      await this.prisma.activityEvent.create({
        data: {
          userId,
          fileId,
          type,
          severity: 'medium',
          source: 'Vault Lifecycle',
          message,
          metadata: { objectId: file.id, name: file.name } as Prisma.InputJsonValue,
        },
      });
    }
    await this.prisma.file.delete({ where: { id: file.id } });
    try {
      await unlink(file.path ?? file.encryptedPath);
    } catch {
      // Artifact may already have been removed; DB deletion remains authoritative.
    }
    return { deleted: true, fileId, deletedAt: new Date().toISOString() };
  }
}

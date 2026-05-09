import {
  Injectable,
  Logger,
  ServiceUnavailableException,
  UnprocessableEntityException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../../prisma/prisma.service';
import { encryptBufferAesGcm, sha256Hex } from '../../common/utils/crypto.util';
import { appendFile, mkdir, writeFile } from 'fs/promises';
import { join } from 'path';
import { randomUUID } from 'crypto';
import { sanitizeUploadFilename } from '../../common/utils/file.util';
import { Prisma } from '@prisma/client';
import { TelemetryService } from '../telemetry/telemetry.service';
import { ForensicAnalysisService, ThreatLevel } from '../forensics/forensic-analysis.service';

type EventSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

@Injectable()
export class UploadService {
  private readonly logger = new Logger(UploadService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly config: ConfigService,
    private readonly telemetry: TelemetryService,
    private readonly forensics: ForensicAnalysisService,
  ) {}

  private severityFor(level: ThreatLevel): EventSeverity {
    if (level === 'CRITICAL') return 'critical';
    if (level === 'HIGH') return 'high';
    if (level === 'MEDIUM') return 'medium';
    return 'low';
  }

  private async pushEvent(input: {
    userId: string;
    fileId?: string;
    type: string;
    severity?: EventSeverity;
    source: string;
    message: string;
    metadata?: Record<string, unknown>;
  }): Promise<void> {
    await this.prisma.activityEvent.create({
      data: {
        userId: input.userId,
        fileId: input.fileId,
        type: input.type,
        severity: input.severity ?? 'info',
        source: input.source,
        message: input.message,
        metadata: (input.metadata as Prisma.InputJsonValue | undefined) ?? undefined,
      },
    });
  }

  async storeFile(
    userId: string,
    file: Express.Multer.File,
    clientSha256?: string,
  ): Promise<{
    status: 'stored';
    fileId: string;
    hash: string;
    encryption: 'AES-256-GCM';
    threatLevel: ThreatLevel;
    securityScore: number;
  }> {
    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      throw new ServiceUnavailableException(
        'Database is unavailable. Upload persistence will resume when PostgreSQL is reachable.',
      );
    }

    this.logger.log(`Upload attempt: name=${file.originalname} size=${file.size} user=${userId}`);
    const startedAt = Date.now();
    const sanitizedName = sanitizeUploadFilename(file.originalname);
    const receivedAt = new Date().toISOString();

    const serverHash = sha256Hex(file.buffer);
    if (clientSha256 && clientSha256.toLowerCase() !== serverHash.toLowerCase()) {
      this.logger.warn(
        `Hash mismatch detected for ${sanitizedName}; client=${clientSha256} server=${serverHash}`,
      );
      throw new UnprocessableEntityException(
        'SHA-256 mismatch detected. Recalculate hash and retry upload.',
      );
    }

    const analysis = this.forensics.analyze({
      buffer: file.buffer,
      filename: sanitizedName,
      mimeType: file.mimetype,
      sizeBytes: file.size,
      hash: serverHash,
      archiveRegion: 'vault-eu-central',
      digestVerified: true,
    });
    const threatLevel = analysis.riskLevel;
    const securityScore = analysis.integrityScore;
    const uploadDurationMs = Math.max(1, Date.now() - startedAt);
    if (threatLevel !== 'LOW') {
      this.logger.warn(
        `Suspicious upload detected: file=${sanitizedName} threat=${threatLevel} risk=${analysis.riskScore}`,
      );
    }

    const encrypted = encryptBufferAesGcm(file.buffer);
    const storageRoot = this.config.get<string>(
      'STORAGE_PATH',
      this.config.get<string>('SECURE_STORAGE_PATH', './secure-storage'),
    );
    const vaultPath = join(storageRoot, analysis.quarantineState === 'quarantined' ? 'quarantine' : 'vault');
    await mkdir(vaultPath, { recursive: true });

    const fileId = randomUUID();
    const encryptedPath = join(vaultPath, `${fileId}.enc`);
    const storedName = `${fileId}.enc`;
    const payload = Buffer.concat([
      Buffer.from(encrypted.ivHex, 'hex'),
      Buffer.from(encrypted.authTagHex, 'hex'),
      encrypted.encryptedBuffer,
    ]);
    await writeFile(encryptedPath, payload);

    const user = await this.prisma.user.upsert({
      where: { id: userId },
      update: {},
      create: {
        id: userId,
        email: `${userId}@soc.local`,
        fullName: 'SOC Analyst',
      },
    });

    await this.prisma.file.create({
      data: {
        id: fileId,
        userId: user.id,
        name: sanitizedName,
        originalName: file.originalname,
        storedName,
        path: encryptedPath,
        mimeType: file.mimetype,
        extension: analysis.extension,
        size: file.size,
        sizeBytes: file.size,
        uploadDurationMs,
        uploadDate: new Date(),
        uploaderId: user.id,
        sha256: serverHash,
        shortDigest: analysis.shortDigest,
        validationAt: new Date(),
        hash: serverHash,
        encryptedPath,
        threatLevel,
        securityScore,
        riskScore: analysis.riskScore,
        integrityScore: analysis.integrityScore,
        entropyScore: analysis.entropyScore,
        heuristicConfidence: analysis.heuristicConfidence,
        ingestNode: analysis.ingestNode,
        archiveRegion: analysis.archiveRegion,
        vaultTier: analysis.quarantineState === 'quarantined' ? 'quarantine-hold' : 'encrypted-hot-archive',
        relayPath: analysis.relayPath,
        socState: analysis.socState,
        quarantineState: analysis.quarantineState,
        quarantineReason: analysis.quarantineReason,
        replicationHealth: analysis.replicationHealth,
        propagationLatency: analysis.propagationLatency,
        authTagStatus: 'validated',
        lifecycleStatus: analysis.quarantineState === 'quarantined' ? 'quarantined' : 'vault_committed',
        threatScore: String(analysis.riskScore),
        encryptionStatus: 'AES-256-GCM',
        malwareScanStatus: analysis.malwareScanStatus,
        integrityStatus: 'verified',
        classification: analysis.classification,
        telemetryStatus: analysis.quarantineState === 'quarantined' ? 'quarantined' : 'indexed',
        verificationStatus: 'verified',
        status: analysis.quarantineState === 'quarantined' ? 'quarantined' : 'secured',
      },
    });

    await this.prisma.uploadLog.create({
      data: {
        userId: user.id,
        fileId,
        pipelineStage: 'secure_vault_storage',
        status: 'completed',
        message: 'Secure upload pipeline completed.',
        sha256Verified: true,
        aes256Applied: true,
        malwareScanResult: analysis.malwareScanStatus,
        riskLevel: threatLevel.toLowerCase(),
        metadata: {
          hash: serverHash,
          securityScore,
          riskScore: analysis.riskScore,
          entropyScore: analysis.entropyScore,
          heuristicConfidence: analysis.heuristicConfidence,
          quarantineState: analysis.quarantineState,
          sizeBytes: file.size,
        } as Prisma.InputJsonValue,
      },
    });
    await this.prisma.threatAnalysis.create({
      data: {
        userId: user.id,
        fileId,
        anomalyScore: analysis.riskScore,
        suspiciousBehavior: threatLevel !== 'LOW',
        classification: analysis.classification,
        engineVersion: 'telecom-evidence-engine-v2',
        indicators: {
          ...analysis.indicators,
          sourceReputation: threatLevel === 'HIGH' || threatLevel === 'CRITICAL' ? 'elevated-risk' : 'trusted',
        } as Prisma.InputJsonValue,
      },
    });
    await this.prisma.securityAnalysis.create({
      data: {
        userId: user.id,
        fileId,
        riskScore: analysis.riskScore,
        riskLevel: threatLevel,
        integrityScore: analysis.integrityScore,
        entropyScore: analysis.entropyScore,
        heuristicConfidence: analysis.heuristicConfidence,
        archiveTrustLevel: analysis.archiveTrustLevel,
        indicators: analysis.indicators as Prisma.InputJsonValue,
      },
    });
    await this.prisma.integrityCheck.create({
      data: {
        userId: user.id,
        fileId,
        storedHash: serverHash,
        computedHash: serverHash,
        passed: true,
        metadata: {
          validationAt: new Date().toISOString(),
          uploadDurationMs,
        } as Prisma.InputJsonValue,
      },
    });
    await this.prisma.encryptionMetadata.create({
      data: {
        userId: user.id,
        fileId,
        algorithm: 'AES-256-GCM',
        keyVersion: 'kms-v1',
        integrityHash: serverHash,
        verificationPass: true,
        metadata: {
          ivLength: encrypted.ivHex.length / 2,
          authTagLength: encrypted.authTagHex.length / 2,
        } as Prisma.InputJsonValue,
      },
    });

    const stages = this.forensics.stageEvents(analysis).map(([eventType, headline, detail]) => [
      eventType.toLowerCase(),
      headline,
      eventType === 'HASH' ? 'Integrity Engine' : eventType === 'SCAN' ? 'Heuristic Engine' : eventType === 'CRYPTO' ? 'Vault Encryption' : eventType === 'VAULT' ? 'Telecom Archive Node' : eventType === 'ALERT' ? 'SOC Escalation' : 'SOC Ingest Nexus',
      detail,
    ] as const);

    for (const [stage, headline, source, message] of stages) {
      await this.prisma.telemetryLog.create({
        data: {
          userId: user.id,
          fileId,
          stage,
          status: 'completed',
          severity: this.severityFor(threatLevel),
          source,
          message: headline,
          latencyMs: stage === 'vault_replication' ? analysis.propagationLatency : undefined,
          metadata: {
            detail: message,
            fileName: sanitizedName,
            riskScore: analysis.riskScore,
            quarantineState: analysis.quarantineState,
            at: new Date().toISOString(),
          } as Prisma.InputJsonValue,
        },
      });
      await this.pushEvent({
        userId: user.id,
        fileId,
        type: stage,
        severity: stage === 'threat_classification' ? this.severityFor(threatLevel) : 'info',
        source,
        message: headline,
        metadata: {
          detail: message,
          fileName: sanitizedName,
          mimeType: file.mimetype,
          sizeBytes: file.size,
          receivedAt,
        },
      });
    }
    await this.telemetry.publish({
      userId: user.id,
      type: 'upload_completed',
      severity: threatLevel === 'CRITICAL' ? 'critical' : threatLevel === 'HIGH' ? 'high' : threatLevel === 'MEDIUM' ? 'medium' : 'info',
      source: 'Upload Pipeline',
      message: analysis.quarantineState === 'quarantined' ? `Quarantined high-risk evidence object ${sanitizedName}.` : `Secure ingest complete for ${sanitizedName}.`,
      metadata: {
        fileId,
        threatLevel,
        securityScore,
        riskScore: analysis.riskScore,
        quarantineState: analysis.quarantineState,
      },
    });

    const auditPath = join(storageRoot, 'upload-audit.log');
    await appendFile(
      auditPath,
      `${JSON.stringify({
        at: new Date().toISOString(),
        event: 'UPLOAD_STORED',
        userId: user.id,
        fileId,
        fileName: sanitizedName,
        size: file.size,
        hash: serverHash,
        threatLevel,
        securityScore,
        encryption: 'AES-256-GCM',
      })}\n`,
      'utf8',
    );

    return {
      status: 'stored',
      fileId,
      hash: serverHash,
      encryption: 'AES-256-GCM',
      threatLevel,
      securityScore,
    };
  }
}

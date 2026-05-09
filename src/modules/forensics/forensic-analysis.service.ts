import { Injectable } from '@nestjs/common';
import { extname } from 'path';

export type ThreatLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type TrustGraphLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface ForensicAnalysisInput {
  buffer: Buffer;
  filename: string;
  mimeType?: string;
  sizeBytes: number;
  hash: string;
  archiveRegion?: string;
  digestVerified?: boolean;
}

export interface ForensicAnalysisResult {
  extension: string;
  shortDigest: string;
  riskLevel: ThreatLevel;
  riskScore: number;
  integrityScore: number;
  entropyScore: number;
  heuristicConfidence: number;
  trustGraph: TrustGraphLevel;
  archiveTrustLevel: string;
  classification: string;
  quarantineState: 'clear' | 'quarantined';
  quarantineReason?: string;
  malwareScanStatus: string;
  socState: string;
  replicationHealth: number;
  propagationLatency: number;
  relayPath: string;
  ingestNode: string;
  archiveRegion: string;
  indicators: Record<string, unknown>;
}

const SUSPICIOUS_KEYWORDS = [
  'patch',
  'update',
  'payload',
  'inject',
  'crack',
  'token',
  'password',
  'admin',
  'bypass',
  'unlock',
];

@Injectable()
export class ForensicAnalysisService {
  calculateEntropy(buffer: Buffer): number {
    if (!buffer.length) return 0;
    const counts = new Array<number>(256).fill(0);
    for (const byte of buffer) counts[byte] += 1;
    const entropy = counts.reduce((sum, count) => {
      if (!count) return sum;
      const p = count / buffer.length;
      return sum - p * Math.log2(p);
    }, 0);
    return Number(((entropy / 8) * 100).toFixed(2));
  }

  analyze(input: ForensicAnalysisInput): ForensicAnalysisResult {
    const extension = extname(input.filename).toLowerCase() || 'none';
    const lowerName = input.filename.toLowerCase();
    const mimeType = input.mimeType || 'application/octet-stream';
    const entropyScore = this.calculateEntropy(input.buffer);
    const textSample = input.buffer.subarray(0, Math.min(input.buffer.length, 64_000)).toString('latin1').toLowerCase();
    const executableExtensions = new Set(['.exe', '.bat', '.cmd', '.ps1']);
    const macroExtensions = new Set(['.docm', '.xlsm']);
    const archiveExtensions = new Set(['.zip']);
    const safeExtensions = new Set(['.txt', '.json', '.csv', '.pdf']);
    const doubleExtension = /\.[a-z0-9]{2,5}\.(exe|bat|cmd|ps1|scr|com)$/i.test(input.filename);
    const suspiciousKeyword = SUSPICIOUS_KEYWORDS.find((keyword) => lowerName.includes(keyword));
    const encodedPayload = /(powershell|frombase64string|invoke-expression|cmd\.exe|wscript|eval\(|atob\(|base64,|mimikatz|meterpreter)/i.test(textSample);
    const executableSignature = input.buffer.subarray(0, 2).toString('latin1') === 'MZ' || textSample.includes('#!/bin/');
    const macroIndicator = macroExtensions.has(extension) || /vba|autoopen|document_open|macros\/vba/i.test(textSample);
    const mimeMismatch =
      (executableExtensions.has(extension) && !/octet|download|msdos|msdownload|shell/i.test(mimeType)) ||
      (extension === '.json' && !/json|octet/.test(mimeType)) ||
      (extension === '.csv' && !/csv|text|octet/.test(mimeType));
    const missingMetadata = !mimeType || mimeType === 'application/octet-stream';
    const oversizedEncryptedBlob = archiveExtensions.has(extension) && input.sizeBytes > 5 * 1024 * 1024;
    const entropyAnomaly = entropyScore >= 92 && input.sizeBytes > 512 * 1024;
    const archiveDepth = archiveExtensions.has(extension) ? Math.min(4, Math.max(1, Math.ceil(input.sizeBytes / (2 * 1024 * 1024)))) : 0;

    let integrityScore = 100;
    if (!safeExtensions.has(extension)) integrityScore -= 25;
    if (doubleExtension) integrityScore -= 20;
    if (mimeMismatch) integrityScore -= 30;
    if (missingMetadata) integrityScore -= 10;
    if (oversizedEncryptedBlob) integrityScore -= 15;
    if (entropyAnomaly) integrityScore -= 20;
    if (encodedPayload || executableSignature || macroIndicator) integrityScore -= 25;
    if (input.digestVerified === false) integrityScore -= 50;
    integrityScore = Math.max(0, Math.min(100, integrityScore));

    const riskLevel = this.riskFromIntegrity(integrityScore);
    const riskScore = 100 - integrityScore;
    const heuristicConfidence = Math.max(0, Math.min(100, integrityScore - (suspiciousKeyword ? 8 : 0)));
    const archiveRegion = input.archiveRegion || 'vault-eu-central';
    const propagationLatency = this.propagationLatency(input.sizeBytes, archiveRegion, archiveDepth);
    const replicationHealth = riskLevel === 'LOW' || riskLevel === 'MEDIUM' ? 99 - archiveDepth : Math.max(72, integrityScore + 25);
    const trustGraph = this.trustGraph({
      digestVerified: input.digestVerified !== false,
      cleanHeuristic: heuristicConfidence >= 80,
      trustedMime: !mimeMismatch,
      safeExtension: safeExtensions.has(extension),
      replicatedArchive: replicationHealth >= 95,
      socValidated: integrityScore >= 80,
    });
    const quarantineState = riskLevel === 'HIGH' || riskLevel === 'CRITICAL' ? 'quarantined' : 'clear';
    const quarantineReason =
      quarantineState === 'quarantined'
        ? [
            executableExtensions.has(extension) ? 'suspicious extension' : undefined,
            doubleExtension ? 'double extension' : undefined,
            mimeMismatch ? 'executable mime mismatch' : undefined,
            entropyAnomaly ? 'entropy anomaly' : undefined,
            encodedPayload ? 'encoded payload indicator' : undefined,
            macroIndicator ? 'macro indicator' : undefined,
            suspiciousKeyword ? `keyword:${suspiciousKeyword}` : undefined,
          ].filter(Boolean).join(', ') || 'risk score exceeded quarantine threshold'
        : undefined;

    return {
      extension,
      shortDigest: `${input.hash.slice(0, 12)}...${input.hash.slice(-8)}`,
      riskLevel,
      riskScore,
      integrityScore,
      entropyScore,
      heuristicConfidence,
      trustGraph,
      archiveTrustLevel: trustGraph === 'HIGH' ? 'trusted' : trustGraph === 'MEDIUM' ? 'watch' : 'soc-review-required',
      classification: this.classificationFromIntegrity(integrityScore),
      quarantineState,
      quarantineReason,
      malwareScanStatus: riskLevel === 'LOW' || riskLevel === 'MEDIUM' ? 'passed' : riskLevel === 'HIGH' ? 'flagged' : 'critical',
      socState: quarantineState === 'quarantined' ? 'soc_review_required' : 'indexed',
      replicationHealth,
      propagationLatency,
      relayPath: this.relayPathForRegion(archiveRegion),
      ingestNode: archiveRegion.includes('asia') ? 'ASIA-INGEST-1' : 'CORE-INGEST-2',
      archiveRegion,
      indicators: {
        extension,
        mimeType,
        doubleExtension,
        suspiciousKeyword: suspiciousKeyword || null,
        encodedPayload,
        executableSignature,
        macroIndicator,
        archiveDepth,
        mimeMismatch,
        missingMetadata,
        oversizedEncryptedBlob,
        entropyAnomaly,
        entropyScore,
      },
    };
  }

  riskFromIntegrity(score: number): ThreatLevel {
    if (score >= 80) return 'LOW';
    if (score >= 60) return 'MEDIUM';
    if (score >= 40) return 'HIGH';
    return 'CRITICAL';
  }

  classificationFromIntegrity(score: number) {
    if (score >= 95) return 'verified';
    if (score >= 80) return 'trusted';
    if (score >= 60) return 'review';
    if (score >= 40) return 'suspicious';
    return 'critical';
  }

  trustGraph(factors: {
    digestVerified: boolean;
    cleanHeuristic: boolean;
    trustedMime: boolean;
    safeExtension: boolean;
    replicatedArchive: boolean;
    socValidated: boolean;
  }): TrustGraphLevel {
    const score = Object.values(factors).filter(Boolean).length;
    if (score >= 5) return 'HIGH';
    if (score >= 4) return 'MEDIUM';
    if (score >= 2) return 'LOW';
    return 'CRITICAL';
  }

  propagationLatency(sizeBytes: number, archiveRegion: string, replicationDepth: number) {
    const base = archiveRegion.toLowerCase().includes('asia') ? 28 : 18;
    const sizePenalty = Math.min(10, Math.floor(sizeBytes / (2 * 1024 * 1024)));
    const latency = base + sizePenalty + replicationDepth * 2;
    return Math.max(18, Math.min(42, latency));
  }

  relayPathForRegion(region: string) {
    return region.toLowerCase().includes('asia')
      ? 'FTTH-UPLINK -> RELAY-ASIA-02 -> VAULT-A'
      : 'FTTH-UPLINK -> RELAY-EAST-01 -> VAULT-A';
  }

  stageEvents(analysis: ForensicAnalysisResult) {
    const events = [
      ['UPLOAD', 'UPLOAD ACCEPTED', 'Upload buffer accepted from telecom uplink.'],
      ['HASH', 'SHA-256 DIGEST GENERATED', 'Cryptographic digest generated and anchored.'],
      ['SCAN', 'HEURISTIC ANALYSIS COMPLETE', `Integrity ${analysis.integrityScore}% · entropy ${analysis.entropyScore}%.`],
      ['CRYPTO', 'AES-256-GCM ENCRYPTION APPLIED', 'Cipher envelope and auth tag committed.'],
      ['VAULT', analysis.quarantineState === 'quarantined' ? 'QUARANTINE REPLICATION COMPLETE' : 'VAULT REPLICATION COMPLETE', `Relay latency ${analysis.propagationLatency}ms.`],
      ['SOC', 'SOC AUDIT COMMIT', `Trust graph ${analysis.trustGraph}.`],
    ];
    if (analysis.quarantineState === 'quarantined') {
      events.push(['ALERT', 'THREAT ANALYSIS REQUIRED', analysis.quarantineReason || 'Object isolated inside telecom quarantine zone.']);
    }
    return events;
  }
}

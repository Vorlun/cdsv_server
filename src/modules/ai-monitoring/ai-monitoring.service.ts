import { Injectable, Logger, NotFoundException } from "@nestjs/common";
import { Prisma } from "@prisma/client";
import { PrismaService } from "../../prisma/prisma.service";

function clamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, n));
}

function isoHourLabel(ms: number): string {
  return new Date(ms).toISOString().slice(11, 16);
}

type IndicatorAgg = Record<string, number>;

const MODEL_IDS = [
  "entropy-analyzer",
  "mime-validator",
  "heuristic-classifier",
  "anomaly-scorer",
] as const;
export type AiModelId = (typeof MODEL_IDS)[number];

@Injectable()
export class AiMonitoringService {
  private readonly logger = new Logger(AiMonitoringService.name);

  /** MLOps-style overrides set via POST actions (survives only process lifetime). */
  private readonly modelOps = new Map<
    string,
    {
      status?: string;
      lastTrainingIso?: string;
      rollbackVersion?: string;
      queuedJobs?: number;
    }
  >();

  constructor(private readonly prisma: PrismaService) {}

  private async audit(
    actor: string,
    action: string,
    detail: Record<string, unknown>,
  ) {
    try {
      const userId =
        (
          await this.prisma.user.findFirst({
            where: { deletedAt: null },
            select: { id: true },
          })
        )?.id ?? null;
      if (!userId) return;
      await this.prisma.activityEvent.create({
        data: {
          userId,
          type: "AI_OPS",
          severity: "info",
          source: "AI Monitoring",
          message: `${action}`,
          metadata: { actor, ...detail } as Prisma.InputJsonValue,
        },
      });
    } catch (e) {
      this.logger.warn(`AI audit skip: ${e instanceof Error ? e.message : e}`);
    }
  }

  async overview(actor?: string) {
    void actor;
    const now = Date.now();
    const since24 = new Date(now - 24 * 3600_000);
    const since48 = new Date(now - 48 * 3600_000);
    const prevStart = new Date(now - 48 * 3600_000);
    const prevEnd = new Date(now - 24 * 3600_000);

    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      return this.emptyOverview("database offline");
    }

    try {
      const [
        fileAgg,
        filesLast24,
        filesPrevWindow,
        pendingScans,
        threatRecent,
        threatPrevCount,
        secAgg,
        telemetryLatency,
        soarSignals,
        analysesSample,
      ] = await Promise.all([
        this.prisma.file.aggregate({
          _count: true,
          _avg: {
            entropyScore: true,
            heuristicConfidence: true,
            uploadDurationMs: true,
            securityScore: true,
          },
        }),
        this.prisma.file.count({ where: { uploadDate: { gte: since24 } } }),
        this.prisma.file.count({
          where: { uploadDate: { gte: prevStart, lt: prevEnd } },
        }),
        this.prisma.file.count({ where: { malwareScanStatus: "pending" } }),
        this.prisma.threatAnalysis.findMany({
          where: { createdAt: { gte: since24 } },
          orderBy: { createdAt: "desc" },
          take: 600,
          select: {
            id: true,
            anomalyScore: true,
            suspiciousBehavior: true,
            classification: true,
            engineVersion: true,
            createdAt: true,
          },
        }),
        this.prisma.threatAnalysis.count({
          where: { createdAt: { gte: prevStart, lt: prevEnd } },
        }),
        this.prisma.securityAnalysis.aggregate({
          where: { createdAt: { gte: since24 } },
          _avg: {
            heuristicConfidence: true,
            entropyScore: true,
            riskScore: true,
          },
          _count: true,
        }),
        this.prisma.telemetryLog.aggregate({
          where: { createdAt: { gte: since24 }, latencyMs: { not: null } },
          _avg: { latencyMs: true },
        }),
        this.prisma.activityEvent.count({
          where: {
            createdAt: { gte: since24 },
            type: { contains: "SOAR", mode: "insensitive" },
          },
        }),
        this.prisma.securityAnalysis.findMany({
          where: { createdAt: { gte: since48 } },
          take: 900,
          select: {
            indicators: true,
            entropyScore: true,
            heuristicConfidence: true,
            createdAt: true,
            riskLevel: true,
          },
        }),
      ]);

      const filesTotal = fileAgg._count;
      const processedFiles = filesTotal;

      const anomalyConfidence = clamp(
        Math.round(
          threatRecent.length
            ? threatRecent.reduce(
                (s, t) => s + Number(t.anomalyScore ?? 0),
                0,
              ) / threatRecent.length
            : Number(fileAgg._avg.entropyScore ?? 0),
        ),
        0,
        100,
      );

      const heuristicAccuracy = clamp(
        Math.round(
          Number(
            secAgg._avg.heuristicConfidence ??
              fileAgg._avg.heuristicConfidence ??
              0,
          ),
        ),
        0,
        100,
      );

      const avgIntegrity = clamp(
        Math.round(Number(fileAgg._avg.securityScore ?? 85)),
        0,
        100,
      );
      const scanPressure = pendingScans > 12 ? 12 : pendingScans > 4 ? 8 : 4;
      const modelHealth = clamp(
        Math.round(
          avgIntegrity * 0.55 + heuristicAccuracy * 0.35 + (100 - scanPressure),
        ),
        0,
        100,
      );

      const trends = {
        filesProcessedDelta: filesPrevWindow
          ? Math.round(
              ((filesLast24 - filesPrevWindow) / Math.max(1, filesPrevWindow)) *
                100,
            )
          : filesLast24 > 0
            ? 100
            : 0,
        threatRunsDelta: threatPrevCount
          ? Math.round(
              ((threatRecent.length - threatPrevCount) /
                Math.max(1, threatPrevCount)) *
                100,
            )
          : threatRecent.length > 0
            ? 100
            : 0,
      };

      const aiHealthState = this.resolveFleetHealth(
        modelHealth,
        pendingScans,
        analysesSample,
      );

      const correlation = {
        soarPlaybookEvents24h: soarSignals,
        uploadPipelinePending: pendingScans,
        crossModuleNote:
          soarSignals > 0
            ? `${soarSignals} SOAR-linked analyst actions in 24h · uploads awaiting scan: ${pendingScans}`
            : `Upload/SOC correlation nominal · pending scans ${pendingScans}`,
      };

      const indicators = this.aggregateIndicators(analysesSample);
      const inferenceEngine = await this.inferenceEngineSnapshot();

      return {
        syncedAt: new Date().toISOString(),
        metrics: {
          anomalyConfidence,
          heuristicAccuracy,
          modelHealth,
          filesProcessed: processedFiles,
          pendingPipelineJobs: pendingScans,
          avgInferenceLatencyMs: Math.round(
            Number(
              telemetryLatency._avg.latencyMs ??
                fileAgg._avg.uploadDurationMs ??
                28,
            ),
          ),
          activeModels: MODEL_IDS.length,
          trends,
          healthState: aiHealthState,
        },
        explainabilitySummary: {
          topIndicators: Object.entries(indicators)
            .sort((a, b) => b[1] - a[1])
            .slice(0, 6)
            .map(([key, hits]) => ({ indicator: key, hits })),
        },
        correlation,
        inferenceEngine,
      };
    } catch (err) {
      this.logger.error(
        `AI overview failed: ${err instanceof Error ? err.message : err}`,
      );
      return this.emptyOverview("aggregation error");
    }
  }

  private resolveFleetHealth(
    modelHealth: number,
    pending: number,
    samples: { riskLevel: string }[],
  ): string {
    const criticalRecent = samples.filter(
      (s) => String(s.riskLevel).toUpperCase() === "CRITICAL",
    ).length;
    if (pending > 40 || criticalRecent > 25) return "Offline";
    if (pending > 18 || modelHealth < 62 || criticalRecent > 12)
      return "Retraining";
    if (pending > 8 || modelHealth < 72 || criticalRecent > 5)
      return "Drift Warning";
    if (modelHealth >= 88 && pending <= 3) return "Optimal";
    return "Stable";
  }

  private aggregateIndicators(rows: { indicators: unknown }[]): IndicatorAgg {
    const acc: IndicatorAgg = {};
    const keys = [
      "entropyAnomaly",
      "mimeMismatch",
      "doubleExtension",
      "encodedPayload",
      "macroIndicator",
      "executableSignature",
      "missingMetadata",
      "oversizedEncryptedBlob",
    ];
    for (const k of keys) acc[k] = 0;
    for (const row of rows) {
      if (!row.indicators || typeof row.indicators !== "object") continue;
      const ind = row.indicators as Record<string, unknown>;
      for (const k of keys) {
        if (ind[k] === true) acc[k] = (acc[k] ?? 0) + 1;
      }
    }
    return acc;
  }

  private emptyOverview(reason: string) {
    return {
      syncedAt: new Date().toISOString(),
      metrics: {
        anomalyConfidence: 0,
        heuristicAccuracy: 0,
        modelHealth: 0,
        filesProcessed: 0,
        pendingPipelineJobs: 0,
        avgInferenceLatencyMs: 0,
        activeModels: MODEL_IDS.length,
        trends: { filesProcessedDelta: 0, threatRunsDelta: 0 },
        healthState: "Offline",
      },
      explainabilitySummary: { topIndicators: [], offlineReason: reason },
      correlation: {
        soarPlaybookEvents24h: 0,
        uploadPipelinePending: 0,
        crossModuleNote: reason,
      },
      inferenceEngine: {
        syncedAt: new Date().toISOString(),
        queuedScans: 0,
        activeInferenceJobs: 0,
        pipelineStages: [],
        scanningState: "offline",
        anomalyCorrelationPairs: 0,
      },
    };
  }

  async models() {
    const since24 = new Date(Date.now() - 24 * 3600_000);
    const since48 = new Date(Date.now() - 48 * 3600_000);

    const [files24, secRecent, secOlder, threatRecent, telRecent] =
      await Promise.all([
        this.prisma.file.findMany({
          where: { uploadDate: { gte: since24 } },
          select: {
            entropyScore: true,
            heuristicConfidence: true,
            uploadDurationMs: true,
            malwareScanStatus: true,
            ingestNode: true,
          },
        }),
        this.prisma.securityAnalysis.findMany({
          where: { createdAt: { gte: since24 } },
          take: 400,
          select: {
            indicators: true,
            heuristicConfidence: true,
            entropyScore: true,
            riskLevel: true,
          },
        }),
        this.prisma.securityAnalysis.findMany({
          where: { createdAt: { gte: since48, lt: since24 } },
          take: 400,
          select: { entropyScore: true },
        }),
        this.prisma.threatAnalysis.findMany({
          where: { createdAt: { gte: since24 } },
          select: { anomalyScore: true, suspiciousBehavior: true },
        }),
        this.prisma.telemetryLog.findMany({
          where: {
            createdAt: { gte: since24 },
            OR: [
              { stage: { equals: "scan", mode: "insensitive" } },
              { stage: { equals: "upload", mode: "insensitive" } },
            ],
          },
          take: 80,
          select: { latencyMs: true },
        }),
      ]);

    const aggInd = this.aggregateIndicators(secRecent);
    const entropyHits = aggInd.entropyAnomaly ?? 0;
    const mimeHits = aggInd.mimeMismatch ?? 0;

    const avgLatency =
      telRecent
        .filter((t) => t.latencyMs != null)
        .reduce((s, t) => s + (t.latencyMs ?? 0), 0) /
      Math.max(1, telRecent.filter((t) => t.latencyMs != null).length);
    const uploadLatency =
      files24
        .filter((f) => f.uploadDurationMs != null)
        .reduce((s, f) => s + (f.uploadDurationMs ?? 0), 0) /
      Math.max(1, files24.filter((f) => f.uploadDurationMs != null).length);

    const latencyMs = Math.round(
      Number.isFinite(avgLatency) && avgLatency > 0
        ? avgLatency
        : uploadLatency || 36,
    );

    const suspicious = threatRecent.filter((t) => t.suspiciousBehavior).length;
    const fpRatio =
      threatRecent.length > 0
        ? clamp(
            100 - Math.round((suspicious / threatRecent.length) * 100),
            0,
            99,
          ) / 100
        : 0.02;

    const recentEntropy = secRecent.length
      ? secRecent.reduce((s, x) => s + Number(x.entropyScore), 0) /
        secRecent.length
      : 0;
    const olderEntropy = secOlder.length
      ? secOlder.reduce((s, x) => s + Number(x.entropyScore), 0) /
        secOlder.length
      : recentEntropy;
    const driftBase = Math.abs(recentEntropy - olderEntropy);

    const catalog = [
      {
        id: "entropy-analyzer",
        displayName: "Entropy Analyzer",
        role: "Buffers · Shannon entropy telemetry",
        version: "telecom-evidence-engine-v2",
      },
      {
        id: "mime-validator",
        displayName: "MIME Validator",
        role: "Declared vs observed content alignment",
        version: "telecom-evidence-engine-v2",
      },
      {
        id: "heuristic-classifier",
        displayName: "Heuristic Classifier",
        role: "Integrity lattice · SOC classifications",
        version: "telecom-evidence-engine-v2",
      },
      {
        id: "anomaly-scorer",
        displayName: "Anomaly Scorer",
        role: "ThreatAnalysis anomaly fusion",
        version: "telecom-evidence-engine-v2",
      },
    ];

    const inferenceRate = Math.round((threatRecent.length / 24) * 10) / 10;

    const nodes = new Set(files24.map((f) => f.ingestNode).filter(Boolean));

    return catalog.map((c, idx) => {
      const op = this.modelOps.get(c.id) ?? {};
      const driftScore = clamp(
        Math.round(driftBase * (idx + 1) * 4 + (entropyHits % 7)),
        0,
        100,
      );

      let accuracy = 88;
      let confidenceTrend = 1;
      if (c.id === "entropy-analyzer") {
        accuracy = clamp(
          100 -
            Math.min(
              40,
              Math.round((entropyHits / Math.max(1, secRecent.length)) * 55),
            ),
          55,
          99,
        );
        confidenceTrend = entropyHits > secRecent.length * 0.22 ? -1 : 1;
      } else if (c.id === "mime-validator") {
        accuracy = clamp(
          100 -
            Math.min(
              35,
              Math.round((mimeHits / Math.max(1, secRecent.length)) * 45),
            ),
          58,
          99,
        );
        confidenceTrend = mimeHits > 5 ? -1 : 1;
      } else if (c.id === "heuristic-classifier") {
        const hc = files24.length
          ? files24.reduce((s, f) => s + (f.heuristicConfidence ?? 0), 0) /
            files24.length
          : 90;
        accuracy = clamp(Math.round(hc), 55, 99);
        confidenceTrend = hc >= 85 ? 1 : -1;
      } else {
        const avgAnom = threatRecent.length
          ? threatRecent.reduce((s, t) => s + Number(t.anomalyScore ?? 0), 0) /
            threatRecent.length
          : 40;
        accuracy = clamp(100 - Math.round(Math.abs(avgAnom - 42) / 2), 52, 98);
        confidenceTrend = suspicious > threatRecent.length * 0.35 ? -1 : 1;
      }

      const status =
        op.status ??
        (driftScore > 78
          ? "retraining"
          : driftScore > 54
            ? "degraded"
            : "active");

      return {
        ...c,
        inferenceRate,
        latencyMs,
        accuracy,
        driftScore,
        falsePositiveRatio: Math.round(fpRatio * 1000) / 1000,
        confidenceTrend,
        activeNodes: nodes.size || 1,
        memoryUsagePct: clamp(38 + driftScore * 0.35 + idx * 3, 22, 94),
        cpuUtilPct: clamp(28 + inferenceRate * 8 + idx * 2, 18, 92),
        lastTrainingIso: op.lastTrainingIso ?? since24.toISOString(),
        rollbackVersion: op.rollbackVersion ?? "telecom-evidence-engine-v1",
        status,
        queuedJobs: op.queuedJobs ?? Math.min(12, Math.round(inferenceRate)),
      };
    });
  }

  async modelDetail(id: string) {
    if (!MODEL_IDS.includes(id as AiModelId))
      throw new NotFoundException(`Unknown model ${id}`);
    const list = await this.models();
    const summary = list.find((m) => m.id === id);
    if (!summary) throw new NotFoundException(`Unknown model ${id}`);

    const since72 = new Date(Date.now() - 72 * 3600_000);
    const [recentThreats, telemetryRows, filesHot] = await Promise.all([
      this.prisma.threatAnalysis.findMany({
        where: { createdAt: { gte: since72 } },
        orderBy: { createdAt: "desc" },
        take: 40,
        include: {
          file: {
            select: {
              id: true,
              name: true,
              mimeType: true,
              classification: true,
            },
          },
        },
      }),
      this.prisma.telemetryLog.findMany({
        where: { createdAt: { gte: since72 } },
        orderBy: { createdAt: "desc" },
        take: 35,
        select: {
          id: true,
          stage: true,
          message: true,
          latencyMs: true,
          severity: true,
          createdAt: true,
        },
      }),
      this.prisma.file.findMany({
        where: {
          OR: [
            { threatLevel: { contains: "HIGH", mode: "insensitive" } },
            { status: "quarantined" },
          ],
          uploadDate: { gte: since72 },
        },
        orderBy: { uploadDate: "desc" },
        take: 25,
        select: {
          id: true,
          name: true,
          entropyScore: true,
          heuristicConfidence: true,
          classification: true,
          malwareScanStatus: true,
        },
      }),
    ]);

    const featureImportance = this.featureBlocksForModel(id, recentThreats);

    return {
      syncedAt: new Date().toISOString(),
      model: summary,
      deployment: {
        coverageRegions: ["vault-eu-central", "vault-ap-southeast"],
        nodesReporting: summary.activeNodes,
      },
      featureImportance,
      inferenceLogs: telemetryRows.slice(0, 14),
      recentDetections: recentThreats.slice(0, 16).map((t) => ({
        id: t.id,
        at: t.createdAt.toISOString(),
        anomalyScore: t.anomalyScore,
        suspicious: t.suspiciousBehavior,
        classification: t.classification,
        fileId: t.fileId,
        fileName: t.file?.name ?? null,
      })),
      anomalyHistory: recentThreats.slice(0, 10).map((t) => ({
        at: t.createdAt.toISOString(),
        score: t.anomalyScore,
      })),
      explainabilitySamples: filesHot.slice(0, 8).map((f) => ({
        fileId: f.id,
        why: `classification=${f.classification} · entropy=${Number(f.entropyScore).toFixed(1)} · heuristic=${f.heuristicConfidence}%`,
        scan: f.malwareScanStatus,
      })),
    };
  }

  private featureBlocksForModel(
    id: string,
    threats: { indicators: unknown }[],
  ) {
    const weights: { feature: string; weight: number }[] = [];
    if (id === "entropy-analyzer") {
      weights.push(
        { feature: "entropy_score", weight: 0.38 },
        { feature: "buffer_variance", weight: 0.22 },
      );
    } else if (id === "mime-validator") {
      weights.push(
        { feature: "mime_alignment", weight: 0.41 },
        { feature: "extension_truth", weight: 0.29 },
      );
    } else if (id === "heuristic-classifier") {
      weights.push(
        { feature: "integrity_lattice", weight: 0.44 },
        { feature: "soc_feedback", weight: 0.18 },
      );
    } else {
      weights.push(
        { feature: "fusion_anomaly", weight: 0.47 },
        { feature: "telemetry_residual", weight: 0.21 },
      );
    }
    let hits = 0;
    for (const t of threats) {
      if (t.indicators && typeof t.indicators === "object") hits++;
    }
    return weights.map((w) => ({
      ...w,
      weight: Math.round(w.weight * 100) / 100,
      supportSamples: hits,
    }));
  }

  async detections(limit = 40) {
    const take = clamp(Number(limit) || 40, 1, 120);
    const rows = await this.prisma.threatAnalysis.findMany({
      orderBy: { createdAt: "desc" },
      take,
      include: {
        file: {
          select: { id: true, name: true, threatLevel: true, mimeType: true },
        },
      },
    });
    return {
      syncedAt: new Date().toISOString(),
      items: rows.map((r) => ({
        id: r.id,
        at: r.createdAt.toISOString(),
        anomalyScore: r.anomalyScore,
        suspiciousBehavior: r.suspiciousBehavior,
        classification: r.classification,
        engineVersion: r.engineVersion,
        modelSource: "threat-analysis-engine",
        file: r.file,
      })),
    };
  }

  async activity() {
    const since24 = Date.now() - 24 * 3600_000;
    const threats = await this.prisma.threatAnalysis.findMany({
      where: { createdAt: { gte: new Date(since24) } },
      select: { createdAt: true, anomalyScore: true, suspiciousBehavior: true },
      take: 2500,
    });

    const bucketMs = (24 * 3600_000) / 24;
    const buckets = Array.from({ length: 24 }, (_, i) => ({
      t: since24 + i * bucketMs,
      detections: 0,
      anomalies: 0,
      confidenceSum: 0,
      confidenceN: 0,
      fpSpike: 0,
    }));

    for (const t of threats) {
      const idx = clamp(
        Math.floor((t.createdAt.getTime() - since24) / bucketMs),
        0,
        23,
      );
      buckets[idx].detections += 1;
      if (t.suspiciousBehavior) buckets[idx].anomalies += 1;
      buckets[idx].confidenceSum += clamp(
        100 - Number(t.anomalyScore ?? 0),
        0,
        100,
      );
      buckets[idx].confidenceN += 1;
      if (!t.suspiciousBehavior && Number(t.anomalyScore ?? 0) >= 55)
        buckets[idx].fpSpike += 1;
    }

    const series = buckets.map((b) => ({
      hour: isoHourLabel(b.t),
      detections: b.detections,
      anomalies: b.anomalies,
      detectionsPerMin: Math.round((b.detections / 60) * 10) / 10,
      confidence: b.confidenceN
        ? Math.round(b.confidenceSum / b.confidenceN)
        : 0,
      modelConfidenceOverlay: b.confidenceN
        ? Math.round(b.confidenceSum / b.confidenceN)
        : 0,
      falsePositiveSpike: b.fpSpike,
    }));

    return { syncedAt: new Date().toISOString(), series };
  }

  async classification() {
    const since72 = new Date(Date.now() - 72 * 3600_000);
    const [threats, files] = await Promise.all([
      this.prisma.threatAnalysis.findMany({
        where: { createdAt: { gte: since72 } },
        select: { classification: true, suspiciousBehavior: true },
        take: 4000,
      }),
      this.prisma.file.findMany({
        where: { uploadDate: { gte: since72 } },
        select: {
          classification: true,
          malwareScanStatus: true,
          threatLevel: true,
          status: true,
        },
        take: 4000,
      }),
    ]);

    const tally = new Map<string, number>();
    const bump = (k: string, v = 1) => tally.set(k, (tally.get(k) ?? 0) + v);

    for (const t of threats) {
      const c = String(t.classification ?? "uncertain").toLowerCase();
      if (/malware|virus|trojan/.test(c)) bump("Malware");
      else if (/suspicious|review/.test(c)) bump("Suspicious Upload");
      else if (/credential|auth/.test(c)) bump("Credential Abuse");
      else if (/obfus|encoder|payload/.test(c)) bump("Payload Obfuscation");
      else if (/exfil|steal|leak/.test(c)) bump("Data Exfiltration");
      else if (/relay|mesh/.test(c)) bump("Relay Manipulation");
      else if (/lateral|pivot/.test(c)) bump("Lateral Movement");
      else if (/trusted|verified/.test(c) && t.suspiciousBehavior)
        bump("AI Uncertain");
      else if (!t.suspiciousBehavior) bump("False Positive");
      else bump("Behavioral Anomaly");
    }

    for (const f of files) {
      const tl = String(f.threatLevel ?? "").toUpperCase();
      const cls = String(f.classification ?? "").toLowerCase();
      if (f.status === "quarantined") bump("Malware");
      else if (tl === "CRITICAL" || tl === "HIGH") bump("Suspicious Upload");
      else if (/macro|double/.test(cls)) bump("Payload Obfuscation");
    }

    const colors: Record<string, string> = {
      Malware: "#EF4444",
      "Suspicious Upload": "#F97316",
      "Credential Abuse": "#FB923C",
      "Payload Obfuscation": "#C084FC",
      "Data Exfiltration": "#A855F7",
      "Relay Manipulation": "#38BDF8",
      "Behavioral Anomaly": "#22D3EE",
      "Lateral Movement": "#818CF8",
      "AI Uncertain": "#94A3B8",
      "False Positive": "#6B7280",
    };

    const rawTotal = [...tally.values()].reduce((a, b) => a + b, 0);
    const slices =
      rawTotal === 0
        ? []
        : [...tally.entries()]
            .filter(([, v]) => v > 0)
            .sort((a, b) => b[1] - a[1])
            .map(([name, count]) => ({
              name,
              count,
              value: Math.round((count / rawTotal) * 1000) / 10,
              color: colors[name] ?? "#64748B",
            }));

    const anomalyCount = threats.filter((t) => t.suspiciousBehavior).length;

    return {
      syncedAt: new Date().toISOString(),
      slices,
      volumeClassified: rawTotal,
      anomalyCount,
      confidenceRange: {
        low: clamp(Math.round(72 - anomalyCount * 0.08), 40, 85),
        high: clamp(Math.round(96 - anomalyCount * 0.04), 70, 99),
      },
    };
  }

  async performance() {
    const series = await this.activity();
    const threats = await this.prisma.threatAnalysis.findMany({
      where: { createdAt: { gte: new Date(Date.now() - 72 * 3600_000) } },
      select: { suspiciousBehavior: true },
      take: 4000,
    });
    const tp = threats.filter((t) => t.suspiciousBehavior).length;
    const fpEstimate = threats.filter((t) => !t.suspiciousBehavior).length;
    const precision = clamp(tp / Math.max(1, tp + fpEstimate * 0.15), 0, 1);
    const recall = clamp(tp / Math.max(1, threats.length * 0.35), 0, 1);
    const f1 =
      precision + recall > 0
        ? Math.round(((2 * precision * recall) / (precision + recall)) * 1000) /
          1000
        : 0;

    const throughput = series.series.map((s) => ({
      hour: s.hour,
      inferences: s.detections,
    }));

    const driftTrend = series.series.map((s, i) => ({
      hour: s.hour,
      drift: clamp(s.anomalies * 3 + (i % 4), 0, 100),
    }));

    return {
      syncedAt: new Date().toISOString(),
      precision: Math.round(precision * 1000) / 1000,
      recall: Math.round(recall * 1000) / 1000,
      f1,
      note: "Ratios derived from ThreatAnalysis suspiciousBehavior labels vs cohort volume — operational SOC estimate, not offline labelled test harness.",
      latencySpark: series.series.map((s) => ({
        hour: s.hour,
        ms: 18 + s.detections * 4 + s.anomalies * 6,
      })),
      throughputSpark: throughput,
      driftTrend,
    };
  }

  async feed(limit = 45) {
    const take = clamp(limit, 10, 120);
    const since = new Date(Date.now() - 96 * 3600_000);

    const [threats, telemetry, activity, secEvents] = await Promise.all([
      this.prisma.threatAnalysis.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: "desc" },
        take,
        include: { file: { select: { name: true } } },
      }),
      this.prisma.telemetryLog.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: "desc" },
        take: Math.floor(take / 2),
      }),
      this.prisma.activityEvent.findMany({
        where: {
          createdAt: { gte: since },
          OR: [
            { type: { contains: "AI", mode: "insensitive" } },
            { type: { contains: "PLAYBOOK", mode: "insensitive" } },
            { message: { contains: "entropy", mode: "insensitive" } },
          ],
        },
        orderBy: { createdAt: "desc" },
        take: Math.floor(take / 3),
      }),
      this.prisma.securityEvent.findMany({
        where: {
          createdAt: { gte: since },
          OR: [
            { message: { contains: "AI", mode: "insensitive" } },
            { message: { contains: "auth", mode: "insensitive" } },
            { eventType: { contains: "AUTH", mode: "insensitive" } },
          ],
        },
        orderBy: { createdAt: "desc" },
        take: Math.floor(take / 3),
      }),
    ]);

    type FeedItem = {
      id: string;
      time: string;
      type: string;
      msg: string;
      level: string;
      confidencePct?: number;
      modelSource?: string;
    };

    const out: FeedItem[] = [];

    for (const t of threats) {
      const score = clamp(Math.round(Number(t.anomalyScore ?? 0)), 0, 100);
      out.push({
        id: `ta-${t.id}`,
        time: t.createdAt.toISOString(),
        type: "AI_DETECTION",
        msg: `${t.classification} · ${t.file?.name ?? "artifact"} — anomaly ${score}%`,
        level: t.suspiciousBehavior
          ? score >= 85
            ? "critical"
            : "high"
          : "medium",
        confidencePct: score,
        modelSource: "threat-analysis-engine",
      });
    }
    for (const row of telemetry) {
      const lv =
        row.severity === "critical"
          ? "critical"
          : row.severity === "high"
            ? "high"
            : row.severity === "medium"
              ? "medium"
              : "info";
      out.push({
        id: `tl-${row.id}`,
        time: row.createdAt.toISOString(),
        type: row.stage.toUpperCase(),
        msg: row.message,
        level: lv,
        modelSource: row.source,
      });
    }
    for (const a of activity) {
      out.push({
        id: `ae-${a.id}`,
        time: a.createdAt.toISOString(),
        type: a.type,
        msg: a.message,
        level:
          a.severity === "critical"
            ? "critical"
            : a.severity === "high"
              ? "high"
              : "info",
        modelSource: a.source,
      });
    }
    for (const e of secEvents) {
      out.push({
        id: `se-${e.id}`,
        time: e.createdAt.toISOString(),
        type: e.eventType,
        msg: e.message,
        level:
          e.severity === "critical"
            ? "critical"
            : e.severity === "high"
              ? "high"
              : "medium",
        modelSource: e.source,
      });
    }

    out.sort((a, b) => new Date(b.time).getTime() - new Date(a.time).getTime());
    return { syncedAt: new Date().toISOString(), items: out.slice(0, take) };
  }

  async inferenceEngineSnapshot() {
    const since = new Date(Date.now() - 6 * 3600_000);
    const [queuedUploadLogs, recentThreats, telBurst] = await Promise.all([
      this.prisma.file.count({ where: { malwareScanStatus: "pending" } }),
      this.prisma.threatAnalysis.count({
        where: { createdAt: { gte: since } },
      }),
      this.prisma.telemetryLog.count({
        where: {
          createdAt: { gte: since },
          stage: { contains: "SCAN", mode: "insensitive" },
        },
      }),
    ]);

    return {
      syncedAt: new Date().toISOString(),
      queuedScans: queuedUploadLogs,
      activeInferenceJobs: Math.min(
        32,
        recentThreats + Math.round(telBurst / 4),
      ),
      pipelineStages: [
        "ingest_buffer",
        "hash_anchor",
        "heuristic_scan",
        "entropy_profile",
        "vault_encrypt",
        "soc_commit",
      ],
      scanningState:
        queuedUploadLogs > 12
          ? "backpressure"
          : queuedUploadLogs > 4
            ? "warming"
            : recentThreats > 80
              ? "hot"
              : "steady",
      anomalyCorrelationPairs: Math.min(recentThreats, 240),
    };
  }

  async modelRetrain(id: string, actor?: string) {
    if (!MODEL_IDS.includes(id as AiModelId))
      throw new NotFoundException(`Unknown model ${id}`);
    const cur = this.modelOps.get(id) ?? {};
    this.modelOps.set(id, {
      ...cur,
      status: "retraining",
      lastTrainingIso: new Date().toISOString(),
    });
    await this.audit(actor ?? "soc-admin", "MODEL_RETRAIN", { modelId: id });
    return { ok: true as const, models: await this.models() };
  }

  async modelRestart(id: string, actor?: string) {
    if (!MODEL_IDS.includes(id as AiModelId))
      throw new NotFoundException(`Unknown model ${id}`);
    const cur = this.modelOps.get(id) ?? {};
    this.modelOps.set(id, {
      ...cur,
      status: "warming",
      queuedJobs: Math.max(0, (cur.queuedJobs ?? 4) - 2),
    });
    await this.audit(actor ?? "soc-admin", "MODEL_RESTART", { modelId: id });
    return { ok: true as const, models: await this.models() };
  }

  async modelRollback(id: string, actor?: string) {
    if (!MODEL_IDS.includes(id as AiModelId))
      throw new NotFoundException(`Unknown model ${id}`);
    const cur = this.modelOps.get(id) ?? {};
    this.modelOps.set(id, {
      ...cur,
      status: "degraded",
      rollbackVersion: "telecom-evidence-engine-v1",
      lastTrainingIso: new Date().toISOString(),
    });
    await this.audit(actor ?? "soc-admin", "MODEL_ROLLBACK", { modelId: id });
    return { ok: true as const, models: await this.models() };
  }
}

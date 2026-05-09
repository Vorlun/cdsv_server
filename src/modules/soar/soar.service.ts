import { Injectable, Logger } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';

type Lifecycle = 'detected' | 'investigating' | 'mitigated' | 'closed';
type SeverityLbl = 'Critical' | 'High' | 'Medium' | 'Low';

type IncidentOverlay = {
  lifecycle?: Lifecycle;
  dismissed?: boolean;
  assignedToEmail?: string | null;
  priority?: string;
};

const LOC_SEEDS: Array<[string, number, number]> = [
  ['tashkent', 41.3, 69.24],
  ['frankfurt', 50.11, 8.68],
  ['singapore', 1.35, 103.82],
  ['amsterdam', 52.37, 4.895],
  ['new york', 40.7128, -74.006],
  ['london', 51.5074, -0.1278],
  ['tokyo', 35.6762, 139.6503],
  ['sydney', -33.8688, 151.2093],
];

function clamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, n));
}

function ipFromMetadata(meta: unknown): string | null {
  if (!meta || typeof meta !== 'object') return null;
  const m = meta as Record<string, unknown>;
  const v = m.ip ?? m.clientIp ?? m.sourceIp;
  return typeof v === 'string' ? v : null;
}

function svgPoint(lat: number, lon: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * 100;
  const y = ((90 - lat) / 180) * 70;
  return { x: clamp(x, 2, 98), y: clamp(y, 2, 68) };
}

function coordsFromLocation(loc: string): { x: number; y: number } {
  const l = loc.toLowerCase();
  for (const [needle, la, lo] of LOC_SEEDS) {
    if (l.includes(needle)) return svgPoint(la, lo);
  }
  let h = 0;
  for (let i = 0; i < l.length; i += 1) h = (Math.imul(31, h) + l.charCodeAt(i)) | 0;
  const x = 12 + Math.abs(h % 76);
  const y = 14 + Math.abs((h >> 8) % 42);
  return { x, y };
}

function mapSeverity(raw?: string): SeverityLbl {
  const s = String(raw ?? 'info').toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high') return 'High';
  if (s === 'medium' || s === 'warn' || s === 'warning') return 'Medium';
  return 'Low';
}

function severityRank(s: SeverityLbl): number {
  const o: Record<SeverityLbl, number> = { Low: 0, Medium: 1, High: 2, Critical: 3 };
  return o[s] ?? 0;
}

function dominantSeverity(a: SeverityLbl, b: SeverityLbl): SeverityLbl {
  return severityRank(a) >= severityRank(b) ? a : b;
}

function bucketHour(rows: { createdAt: Date }[], buckets: number, windowMs: number): number[] {
  const now = Date.now();
  const start = now - windowMs;
  const bin = windowMs / buckets;
  const out = Array.from({ length: buckets }, () => 0);
  for (const r of rows) {
    const t = r.createdAt.getTime();
    if (t < start || t > now) continue;
    const i = Math.min(buckets - 1, Math.floor((t - start) / bin));
    out[i] += 1;
  }
  return out;
}

function labelTimelineThreats(counts: number[]): Array<{ time: string; threats: number }> {
  const labels = ['-24h', '-21h', '-18h', '-15h', '-12h', '-9h', '-6h', '-3h', 'Now'];
  return counts.map((threats, i) => ({
    time: labels[i] ?? `T${i}`,
    threats,
  }));
}

@Injectable()
export class SoarService {
  private readonly logger = new Logger(SoarService.name);
  private iterations = 0;
  private readonly overlays = new Map<string, IncidentOverlay>();
  private readonly blockedIps = new Set<string>();
  private lastMetricPulse: {
    detecting: number;
    investigating: number;
    mitigated: number;
    globalRiskScore: number;
  } | null = null;

  constructor(private readonly prisma: PrismaService) {}

  private overlay(id: string): IncidentOverlay {
    return this.overlays.get(id) ?? {};
  }

  private setOverlay(id: string, patch: IncidentOverlay) {
    const cur = this.overlays.get(id) ?? {};
    this.overlays.set(id, { ...cur, ...patch });
  }

  async applyAction(input: {
    incidentId: string;
    action: string;
    actor?: string;
    assigneeEmail?: string;
  }): Promise<{ ok: true }> {
    const { incidentId, action, actor, assigneeEmail } = input;
    const actorSafe = actor ?? 'soc-analyst';

    if (action === 'investigate') {
      this.setOverlay(incidentId, { lifecycle: 'investigating', dismissed: false });
    } else if (action === 'block') {
      this.setOverlay(incidentId, { lifecycle: 'mitigated', dismissed: false });
      const ip = incidentId.startsWith('SOAR-IP-') ? incidentId.slice('SOAR-IP-'.length).split('-')[0] : '';
      if (ip && /^\d{1,3}\./.test(ip)) this.blockedIps.add(ip);
    } else if (action === 'ignore') {
      this.setOverlay(incidentId, { lifecycle: 'closed', dismissed: true });
    } else if (action === 'assign' && assigneeEmail) {
      this.setOverlay(incidentId, { assignedToEmail: assigneeEmail });
    }

    try {
      const actorUserId =
        (await this.prisma.user.findFirst({ where: { deletedAt: null }, select: { id: true } }))?.id ??
        null;
      if (actorUserId) {
        await this.prisma.activityEvent.create({
          data: {
            userId: actorUserId,
            type: 'SOAR_PLAYBOOK',
            severity: 'info',
            source: 'SOAR Command',
            message: `SOAR ${action} · ${incidentId}`,
            metadata: {
              incidentId,
              action,
              actor: actorSafe,
              assigneeEmail: assigneeEmail ?? null,
            } as Prisma.InputJsonValue,
          },
        });
      }
    } catch (e) {
      this.logger.warn(`SOAR audit log skipped: ${e instanceof Error ? e.message : e}`);
    }

    return { ok: true };
  }

  private buildIncidentsAndMix(params: {
    secEvents: Array<{
      id: string;
      userId: string | null;
      eventType: string;
      severity: string;
      message: string;
      createdAt: Date;
      metadata: unknown;
    }>;
    files: Array<{
      id: string;
      userId: string;
      name: string | null;
      threatLevel: string;
      status: string;
      malwareScanStatus: string | null;
      uploadDate: Date;
    }>;
    sessions: Array<{ userId: string; ip: string; location: string; lastActive: Date }>;
    usersById: Map<string, { email: string; fullName: string | null }>;
  }): {
    incidents: object[];
    attackMix: Array<{ name: string; value: number; color: string }>;
    mapPoints: object[];
    metricsBase: { detecting: number; investigating: number; mitigated: number; globalRiskScore: number };
  } {
    const { secEvents, files, sessions, usersById } = params;

    const ipFromMeta = (meta: unknown): string | null => {
      if (!meta || typeof meta !== 'object') return null;
      const m = meta as Record<string, unknown>;
      const v = m.ip ?? m.clientIp ?? m.sourceIp;
      return typeof v === 'string' ? v : null;
    };

    type Agg = {
      id: string;
      ip: string;
      principal: string;
      rows: typeof secEvents;
      severity: SeverityLbl;
      attempts: number;
      headline: string;
      type: string;
      geoLabel: string;
      correlationCount: number;
    };

    const byIp = new Map<string, Agg>();
    for (const ev of secEvents) {
      let ip = ipFromMeta(ev.metadata);
      if (!ip && ev.userId) {
        const sess = sessions.find((s) => s.userId === ev.userId);
        ip = sess?.ip ?? null;
      }
      if (!ip) ip = 'internal-plane';
      const key = ip;
      const pr = ev.userId ? usersById.get(ev.userId)?.email ?? ev.userId : 'system';
      const geo =
        sessions.find((s) => s.ip === ip)?.location ??
        sessions.find((s) => s.userId === ev.userId)?.location ??
        'Unknown region';
      const sev = mapSeverity(ev.severity);
      if (!byIp.has(key)) {
        byIp.set(key, {
          id: `SOAR-IP-${ip.replace(/[^a-zA-Z0-9.-]/g, '')}-${key === 'internal-plane' ? 'INT' : 'SRC'}`,
          ip,
          principal: pr,
          rows: [],
          severity: sev,
          attempts: 0,
          headline: '',
          type: 'Telemetry correlation',
          geoLabel: geo,
          correlationCount: 0,
        });
      }
      const a = byIp.get(key)!;
      a.rows.push(ev);
      a.severity = dominantSeverity(a.severity, sev);
      a.attempts += 1;
      a.correlationCount += 1;
    }

    if (byIp.size === 0 && secEvents.length) {
      const ev = secEvents[0];
      byIp.set('singleton', {
        id: `SOAR-EVT-${ev.id.slice(0, 8)}`,
        ip: 'internal-plane',
        principal: ev.userId ? usersById.get(ev.userId)?.email ?? ev.userId : 'system',
        rows: secEvents.slice(0, 40),
        severity: mapSeverity(ev.severity),
        attempts: secEvents.length,
        headline: 'Aggregate SOC telemetry',
        type: 'Security event burst',
        geoLabel: 'Multi-region',
        correlationCount: secEvents.length,
      });
    }

    for (const f of files) {
      const tl = String(f.threatLevel ?? '').toUpperCase();
      const hot =
        tl === 'CRITICAL' ||
        tl === 'HIGH' ||
        String(f.status).toLowerCase() === 'quarantined' ||
        String(f.malwareScanStatus ?? '')
          .toLowerCase()
          .includes('suspicious');
      if (!hot) continue;
      const uid = f.userId;
      const id = `SOAR-FILE-${uid.slice(0, 8)}`;
      const email = usersById.get(uid)?.email ?? uid;
      const sess = sessions.find((s) => s.userId === uid);
      const ip = sess?.ip ?? 'vault-origin';
      const geo = sess?.location ?? 'Vault ingest';
      const sev: SeverityLbl = tl === 'CRITICAL' ? 'Critical' : tl === 'HIGH' ? 'High' : 'Medium';
      if (!byIp.has(`file-${uid}`)) {
        byIp.set(`file-${uid}`, {
          id,
          ip,
          principal: email,
          rows: [],
          severity: sev,
          attempts: 1,
          headline: `Suspicious artifact · ${f.name ?? 'object'}`,
          type: 'Malware / upload anomaly',
          geoLabel: geo,
          correlationCount: 1,
        });
      } else {
        const cur = byIp.get(`file-${uid}`)!;
        cur.attempts += 1;
        cur.correlationCount += 1;
        cur.severity = dominantSeverity(cur.severity, sev);
      }
    }

    let malwareN = 0;
    let bruteN = 0;
    let phishN = 0;
    let ransomN = 0;
    let insiderN = 0;
    let relayN = 0;
    let aiN = 0;

    const classifyText = (t: string): void => {
      const x = t.toLowerCase();
      if (/ransom|encrypt.?lock|lockbit/i.test(x)) ransomN += 1;
      else if (/phish|credential.?harvest|spear/i.test(x)) phishN += 1;
      else if (/brute|password.?spray|credential.?stuff/i.test(x)) bruteN += 1;
      else if (/insider|privilege|escalat/i.test(x)) insiderN += 1;
      else if (/relay|mesh|replication|tls|node/i.test(x)) relayN += 1;
      else if (/malware|virus|trojan|quarantine/i.test(x)) malwareN += 1;
    };

    for (const ev of secEvents) {
      classifyText(`${ev.eventType} ${ev.message}`);
    }
    for (const f of files) {
      classifyText(`${f.threatLevel} ${f.malwareScanStatus} ${f.status}`);
    }

    aiN = files.filter((f) => ['HIGH', 'CRITICAL', 'MEDIUM'].includes(String(f.threatLevel).toUpperCase())).length;

    const rawMix =
      malwareN +
      bruteN +
      phishN +
      ransomN +
      insiderN +
      relayN +
      aiN +
      Math.max(0, secEvents.length) +
      Math.max(0, files.length);
    const mixSum = Math.max(1, rawMix);
    const toPct = (n: number) => Math.round((n / mixSum) * 100);

    const attackMix = [
      { name: 'Malware', value: toPct(malwareN + Math.floor(aiN / 3)), color: '#EF4444' },
      { name: 'Brute force', value: toPct(bruteN), color: '#F97316' },
      { name: 'Phishing', value: toPct(phishN), color: '#FBBF24' },
      { name: 'Ransomware', value: toPct(ransomN), color: '#DC2626' },
      { name: 'Insider anomaly', value: toPct(insiderN), color: '#A855F7' },
      { name: 'Relay abuse', value: toPct(relayN), color: '#38BDF8' },
      { name: 'AI anomaly cluster', value: toPct(Math.max(1, aiN)), color: '#34D399' },
    ];

    const incidents: object[] = [];
    let detecting = 0;
    let investigating = 0;
    let mitigated = 0;

    const now = Date.now();
    for (const agg of byIp.values()) {
      const ov = this.overlay(agg.id);
      let lifecycle: Lifecycle = ov.lifecycle ?? 'detected';
      if (ov.dismissed) lifecycle = 'closed';
      const riskScore = clamp(
        38 +
          severityRank(agg.severity) * 14 +
          Math.min(28, agg.attempts * 2) +
          (agg.ip !== 'internal-plane' && agg.ip !== 'vault-origin' ? 6 : 0),
        22,
        99,
      );

      const openedAt = agg.rows[0]?.createdAt ?? files.find((f) => agg.id.includes(f.userId.slice(0, 8)))?.uploadDate ?? new Date(now - 3600_000);
      const minutesOpen = Math.max(1, Math.round((now - openedAt.getTime()) / 60_000));
      const slaBudget = 90;
      const slaConsumed = clamp(Math.round((minutesOpen / slaBudget) * 100), 0, 100);

      if (lifecycle === 'detected') detecting += 1;
      else if (lifecycle === 'investigating') investigating += 1;
      else if (lifecycle === 'mitigated') mitigated += 1;

      const coords =
        agg.ip === 'internal-plane' || agg.ip === 'vault-origin'
          ? coordsFromLocation(agg.geoLabel)
          : coordsFromLocation(`${agg.geoLabel}-${agg.ip}`);

      incidents.push({
        id: agg.id,
        type: agg.type,
        headline: agg.headline || `${agg.severity} correlated pressure`,
        ip: agg.ip,
        principal: agg.principal,
        attempts: agg.attempts,
        riskScore,
        severity: agg.severity,
        lifecycle,
        dismissed: Boolean(ov.dismissed),
        priority: agg.severity === 'Critical' ? 'escalated' : 'elevated',
        escalationTier: agg.severity === 'Critical' ? 2 : 1,
        slaBreached: slaConsumed >= 100,
        slaConsumedPercent: slaConsumed,
        slaBudgetMinutes: slaBudget,
        minutesOpen,
        geoLabel: agg.geoLabel,
        playbookBanner:
          lifecycle === 'detected'
            ? 'Automated triage — playbook AWAITING_ANALYST_ACK'
            : lifecycle === 'investigating'
              ? 'Active investigation queue — preserve chain of custody'
              : undefined,
        assignedToEmail: ov.assignedToEmail ?? null,
        correlationCount: agg.correlationCount,
        aiSummary: `Confidence ${clamp(riskScore + 4, 40, 98)}% · Class ${agg.type}`,
        threatConfidence: clamp(riskScore + 3, 35, 97),
      });
    }

    const mapPoints: object[] = [];
    const sessDistinct = [...sessions].sort((a, b) => b.lastActive.getTime() - a.lastActive.getTime()).slice(0, 14);
    let mpi = 0;
    for (const s of sessDistinct) {
      const { x, y } = coordsFromLocation(s.location);
      const related = secEvents.filter((e) => e.userId === s.userId).length;
      const sev: SeverityLbl = related >= 6 ? 'High' : related >= 2 ? 'Medium' : 'Low';
      mapPoints.push({
        id: `mp-${s.userId}-${mpi}`,
        x,
        y,
        severity: sev,
        label: `${s.location}, ${related} evt`,
        pulse: mpi,
      });
      mpi += 1;
    }

    const totalRisk =
      incidents.length === 0
        ? 12
        : clamp(
            Math.round(
              incidents.reduce((sum, inc: any) => sum + Number(inc.riskScore ?? 40), 0) / Math.max(1, incidents.length),
            ),
            8,
            99,
          );

    const metricsBase = {
      detecting,
      investigating,
      mitigated,
      globalRiskScore: totalRisk,
    };

    return { incidents, attackMix, mapPoints, metricsBase };
  }

  async buildSnapshot() {
    this.iterations += 1;
    if (!this.prisma.isReady() && !(await this.prisma.reconnect())) {
      return this.emptySnapshot('database offline');
    }

    try {
      const since24 = new Date(Date.now() - 24 * 3600_000);
      const since72 = new Date(Date.now() - 72 * 3600_000);

      const [secEvents, activity, files, sessions, users, threatRuns] = await Promise.all([
        this.prisma.securityEvent.findMany({
          where: { createdAt: { gte: since72 } },
          orderBy: { createdAt: 'desc' },
          take: 220,
          select: {
            id: true,
            userId: true,
            eventType: true,
            severity: true,
            message: true,
            source: true,
            metadata: true,
            createdAt: true,
          },
        }),
        this.prisma.activityEvent.findMany({
          where: { createdAt: { gte: since24 } },
          orderBy: { createdAt: 'desc' },
          take: 160,
          select: {
            id: true,
            type: true,
            severity: true,
            message: true,
            source: true,
            createdAt: true,
          },
        }),
        this.prisma.file.findMany({
          where: {
            OR: [
              { threatLevel: { contains: 'HIGH', mode: 'insensitive' } },
              { threatLevel: { contains: 'CRITICAL', mode: 'insensitive' } },
              { threatLevel: { contains: 'MEDIUM', mode: 'insensitive' } },
              { status: 'quarantined' },
            ],
          },
          orderBy: { uploadDate: 'desc' },
          take: 80,
          select: {
            id: true,
            userId: true,
            name: true,
            threatLevel: true,
            status: true,
            malwareScanStatus: true,
            uploadDate: true,
          },
        }),
        this.prisma.session.findMany({
          orderBy: { lastActive: 'desc' },
          take: 120,
          select: { userId: true, ip: true, location: true, lastActive: true },
        }),
        this.prisma.user.findMany({
          where: { deletedAt: null },
          take: 80,
          select: { id: true, email: true, fullName: true, role: true },
        }),
        this.prisma.threatAnalysis.findMany({
          where: { createdAt: { gte: since24 }, suspiciousBehavior: true },
          take: 40,
          select: { id: true, classification: true, anomalyScore: true, createdAt: true },
        }),
      ]);

      const usersById = new Map(users.map((u) => [u.id, { email: u.email, fullName: u.fullName }]));

      let { incidents, attackMix, mapPoints, metricsBase } = this.buildIncidentsAndMix({
        secEvents,
        files,
        sessions,
        usersById,
      });

      if (incidents.length === 0) {
        incidents = [
          {
            id: 'SOAR-SOC-BASELINE',
            type: 'SOC readiness',
            headline: 'Telemetry mesh nominal — sustained observability',
            ip: '127.0.0.1',
            principal: 'soc-platform',
            attempts: secEvents.length + activity.length,
            riskScore: clamp(14 + Math.min(40, secEvents.length + activity.length), 12, 44),
            severity: 'Low' as SeverityLbl,
            lifecycle: (this.overlay('SOAR-SOC-BASELINE').lifecycle ?? 'detected') as Lifecycle,
            dismissed: Boolean(this.overlay('SOAR-SOC-BASELINE').dismissed),
            priority: 'low',
            escalationTier: 1,
            slaBreached: false,
            slaConsumedPercent: 8,
            slaBudgetMinutes: 90,
            minutesOpen: 6,
            geoLabel: sessions[0]?.location ?? 'Primary SOC region',
            playbookBanner: 'Awaiting adversarial signal — correlation engine armed',
            assignedToEmail: this.overlay('SOAR-SOC-BASELINE').assignedToEmail ?? null,
            correlationCount: secEvents.length + activity.length,
            aiSummary: 'Baseline noise floor within expected envelope.',
            threatConfidence: 22,
          },
        ];
        const baseline = incidents[0] as { riskScore: number };
        metricsBase = {
          detecting: 1,
          investigating: 0,
          mitigated: 0,
          globalRiskScore: baseline.riskScore,
        };
      }

      const timelineCounts = bucketHour(secEvents, 8, 24 * 3600_000);
      const timeline = labelTimelineThreats(timelineCounts);

      const countryMap = new Map<string, number>();
      for (const s of sessions) {
        const region = s.location?.split(',').pop()?.trim() || s.location || 'Unknown';
        countryMap.set(region, (countryMap.get(region) ?? 0) + 1);
      }
      for (const ev of secEvents.slice(0, 40)) {
        const fake = ipFromMetadata(ev.metadata);
        if (fake) {
          const geoHint = fake.startsWith('10.') || fake.startsWith('192.168') ? 'Private RFC1919' : 'External ingress';
          countryMap.set(geoHint, (countryMap.get(geoHint) ?? 0) + 1);
        }
      }
      const topCountries = [...countryMap.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, 8)
        .map(([country, count]) => ({ country, count }));

      const unifiedFeed = [...secEvents.slice(0, 35), ...activity.slice(0, 25)].map((row: any) => ({
        id: row.id,
        severity: mapSeverity(row.severity),
        time: row.createdAt.toISOString().slice(11, 19),
        text: `${row.eventType ?? row.type}: ${row.message}`,
        source: row.source ?? 'telemetry',
        attackType: row.eventType ?? row.type,
      }));

      const auditTrail = activity
        .filter((a) => /SOAR|QUARANTINE|DELETE|SESSION|ADMIN/i.test(a.type))
        .slice(0, 14)
        .map((a) => ({
          id: a.id,
          actor: a.source ?? 'analyst-plane',
          at: a.createdAt.toISOString(),
          action: a.type,
          detail: a.message,
        }));

      const playbookAudit = [
        ...activity
          .filter((a) => /PLAYBOOK|RESCAN|PIPELINE/i.test(a.type))
          .slice(0, 8)
          .map((a) => ({
            id: `pb-act-${a.id}`,
            ruleId: a.type,
            at: a.createdAt.toISOString(),
            outcome: 'completed',
            detail: a.message,
            targetIp: null as string | null,
          })),
        ...secEvents.slice(0, 6).map((e) => ({
          id: `pb-sec-${e.id}`,
          ruleId: `CORRELATION_${e.eventType}`,
          at: e.createdAt.toISOString(),
          outcome: mapSeverity(e.severity) === 'Critical' ? 'running' : 'queued',
          detail: e.message,
          targetIp: ipFromMetadata(e.metadata),
        })),
      ];

      const eligibleAssignees = users
        .filter((u) => ['admin', 'analyst'].includes(String(u.role ?? '').toLowerCase()))
        .map((u) => ({ email: u.email, name: u.fullName ?? u.email }));

      const activeInvestigations = incidents
        .filter((i: any) => i.lifecycle === 'investigating')
        .map((i: any) => i.id);

      const prev = this.lastMetricPulse;
      const riskNow = Number(metricsBase.globalRiskScore ?? 0);
      const metrics = {
        ...metricsBase,
        trendDetecting: prev ? metricsBase.detecting - prev.detecting : 0,
        trendInvestigating: prev ? metricsBase.investigating - prev.investigating : 0,
        trendMitigated: prev ? metricsBase.mitigated - prev.mitigated : 0,
        trendRisk: prev ? riskNow - prev.globalRiskScore : 0,
      };
      this.lastMetricPulse = {
        detecting: metricsBase.detecting,
        investigating: metricsBase.investigating,
        mitigated: metricsBase.mitigated,
        globalRiskScore: riskNow,
      };

      return {
        syncedAt: new Date().toISOString(),
        iterations: this.iterations,
        metrics,
        incidents,
        unifiedFeed,
        auditTrail,
        playbookAudit,
        mapPoints,
        attackMix,
        timeline,
        topCountries: topCountries.length ? topCountries : [{ country: 'Observability baseline', count: sessions.length || 1 }],
        eligibleAssignees,
        activeInvestigations,
        blockedIpCount: this.blockedIps.size,
        threatEngine: {
          anomalyRuns24h: threatRuns.length,
          classifications: threatRuns.slice(0, 6).map((t) => ({
            label: t.classification ?? 'AI cluster',
            score: Math.round(Number(t.anomalyScore ?? 0)),
            at: t.createdAt.toISOString(),
          })),
        },
      };
    } catch (err) {
      this.logger.error(`SOAR snapshot failed: ${err instanceof Error ? err.message : err}`);
      return this.emptySnapshot('aggregation error');
    }
  }

  private emptySnapshot(reason: string) {
    return {
      syncedAt: new Date().toISOString(),
      iterations: this.iterations,
      metrics: {
        detecting: 0,
        investigating: 0,
        mitigated: 0,
        globalRiskScore: 0,
        trendDetecting: 0,
        trendInvestigating: 0,
        trendMitigated: 0,
        trendRisk: 0,
      },
      incidents: [],
      unifiedFeed: [],
      auditTrail: [],
      playbookAudit: [],
      mapPoints: [],
      attackMix: [
        { name: 'Malware', value: 0, color: '#EF4444' },
        { name: 'Brute force', value: 0, color: '#F97316' },
        { name: 'Phishing', value: 0, color: '#FBBF24' },
        { name: 'Ransomware', value: 0, color: '#DC2626' },
        { name: 'Insider anomaly', value: 0, color: '#A855F7' },
        { name: 'Relay abuse', value: 0, color: '#38BDF8' },
        { name: 'AI anomaly cluster', value: 0, color: '#34D399' },
      ],
      timeline: labelTimelineThreats([0, 0, 0, 0, 0, 0, 0, 0]),
      topCountries: [{ country: reason, count: 0 }],
      eligibleAssignees: [],
      activeInvestigations: [],
      blockedIpCount: 0,
      threatEngine: { anomalyRuns24h: 0, classifications: [] },
    };
  }

  async getSnapshot() {
    return this.buildSnapshot();
  }

  async getIncidents() {
    const s = await this.buildSnapshot();
    return { syncedAt: s.syncedAt, incidents: s.incidents };
  }

  async getFeed() {
    const s = await this.buildSnapshot();
    return { syncedAt: s.syncedAt, items: s.unifiedFeed };
  }

  async getCampaigns() {
    const s = await this.buildSnapshot();
    return { syncedAt: s.syncedAt, attackMix: s.attackMix, iterations: s.iterations };
  }

  async getTimeline() {
    const s = await this.buildSnapshot();
    return { syncedAt: s.syncedAt, timeline: s.timeline };
  }

  async getGeography() {
    const s = await this.buildSnapshot();
    return { syncedAt: s.syncedAt, topCountries: s.topCountries, mapPoints: s.mapPoints };
  }

  async getPlaybooks() {
    const s = await this.buildSnapshot();
    return { syncedAt: s.syncedAt, playbookAudit: s.playbookAudit, auditTrail: s.auditTrail };
  }

  async getMetrics() {
    const s = await this.buildSnapshot();
    return { syncedAt: s.syncedAt, metrics: s.metrics, threatEngine: s.threatEngine };
  }
}

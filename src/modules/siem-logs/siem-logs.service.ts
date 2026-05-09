import { Injectable, NotFoundException } from '@nestjs/common';
import type {
  ActivityEvent,
  AdminAuditLog,
  IntegrityCheck,
  SecurityEvent,
  TelemetryLog,
  ThreatAnalysis,
  UploadLog,
  User,
} from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';
import type { LogsFilterCriteriaDto } from './dto/siem-logs.dto';

export type SiemAuditRow = {
  id: string;
  timestamp: string;
  user: string;
  email: string;
  ip: string;
  location: string;
  device: string;
  action: string;
  severity: string;
  result: string;
  meta: {
    risk: number;
    sessionId: string;
    category?: string;
    sourceType?: string;
    disposition?: string;
    rawSource?: string;
    node?: string;
    attackType?: string;
    denyReason?: string;
    payloadPreview?: string;
    eventRef?: string;
  };
};

type VolumeRow = {
  name: string;
  auth: number;
  upload: number;
  telemetry: number;
  ai: number;
  threat: number;
  api: number;
  total: number;
};

function metaRecord(m: unknown): Record<string, unknown> {
  if (m && typeof m === 'object' && !Array.isArray(m)) {
    return m as Record<string, unknown>;
  }
  return {};
}

function pickStr(meta: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const v = meta[k];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return '';
}

function pickIp(meta: Record<string, unknown>): string {
  const raw = pickStr(meta, [
    'ip',
    'clientIp',
    'sourceIp',
    'remoteIp',
    'srcIp',
    'forwardedFor',
  ]);
  return raw.slice(0, 45);
}

function mapSeverity(raw: string): 'Low' | 'Medium' | 'High' | 'Critical' {
  const s = String(raw ?? '').toLowerCase();
  if (s.includes('critical')) return 'Critical';
  if (s.includes('high')) return 'High';
  if (s.includes('medium') || s.includes('warn')) return 'Medium';
  return 'Low';
}

function hashToBucket(id: string, mod: number): number {
  let h = 0;
  for (let i = 0; i < id.length; i += 1) {
    h = (h * 31 + id.charCodeAt(i)) >>> 0;
  }
  return h % mod;
}

function deterministicRisk(
  id: string,
  severity: string,
  result: string,
): number {
  let base =
    severity === 'Critical'
      ? 94
      : severity === 'High'
        ? 78
        : severity === 'Medium'
          ? 52
          : 28;
  if (/blocked|denied/i.test(result)) base = Math.min(100, base + 12);
  return Math.min(100, base + hashToBucket(id, 7));
}

function deterministicSessionId(sourceKey: string): string {
  const n = hashToBucket(sourceKey, 90000);
  return `sess_${10000 + n}`;
}

function dispositionLabel(row: SiemAuditRow): string {
  const d = row.meta.disposition;
  if (d) return d;
  const low = `${row.action} ${row.result}`.toLowerCase();
  if (/quarantine/i.test(low)) return 'Quarantined';
  if (row.result === 'Denied') return 'Escalated';
  if (row.result === 'Blocked') return 'Blocked';
  if (row.result === 'Failed') return 'Investigating';
  if (/mitigat/i.test(low)) return 'Mitigated';
  return 'Allowed';
}

function inferAttackType(
  row: Pick<SiemAuditRow, 'action' | 'result'> & {
    meta?: Pick<SiemAuditRow['meta'], 'attackType'>;
  },
): string {
  const m = row.meta?.attackType;
  if (m) return m;
  const hay = `${row.action} ${row.result}`.toLowerCase();
  if (/brute|credential|password|login/.test(hay)) return 'Credential abuse';
  if (/malware|virus|trojan/.test(hay)) return 'Malware';
  if (/api|probe|rate/.test(hay)) return 'API abuse';
  if (/rbac|forbidden|403/.test(hay)) return 'RBAC violation';
  if (/upload/.test(hay)) return 'Upload anomaly';
  return 'Policy enforcement';
}

function pctTrend(curr: number, prev: number): string {
  if (prev <= 0) return curr > 0 ? '+100%' : '0%';
  const d = ((curr - prev) / prev) * 100;
  const sign = d >= 0 ? '+' : '';
  return `${sign}${Math.round(d)}%`;
}

function normalizeRangeToken(
  raw?: string,
): 'today' | '7d' | '30d' | 'all' | '72h' {
  const u = String(raw ?? 'today');
  if (u === 'Last 7 Days') return '7d';
  if (u === 'Last 30 Days') return '30d';
  const lower = u.toLowerCase();
  if (lower === '7d' || lower === 'last 7 days') return '7d';
  if (lower === '30d' || lower === 'last 30 days') return '30d';
  if (lower === 'all') return 'all';
  if (lower === '72h') return '72h';
  return 'today';
}

function rangeStartMs(token: 'today' | '7d' | '30d' | 'all' | '72h'): number | null {
  const now = Date.now();
  if (token === 'all') return null;
  if (token === 'today') {
    const d = new Date();
    d.setHours(0, 0, 0, 0);
    return d.getTime();
  }
  if (token === '7d') return now - 7 * 86400000;
  if (token === '30d') return now - 30 * 86400000;
  if (token === '72h') return now - 72 * 3600000;
  return null;
}

@Injectable()
export class SiemLogsService {
  private readonly approxBytesPerRow = 428;

  constructor(private readonly prisma: PrismaService) {}

  parseCompositeId(id: string): { prefix: string; uuid: string } | null {
    const prefixes = ['ae', 'se', 'tl', 'ul', 'ta', 'aal', 'ic'] as const;
    for (const p of prefixes) {
      const m = `${p}-`;
      if (id.startsWith(m)) {
        const uuid = id.slice(m.length);
        if (/^[0-9a-f-]{36}$/i.test(uuid)) return { prefix: p, uuid };
      }
    }
    return null;
  }

  async countApproxSince(since: Date): Promise<number> {
    const [
      activity,
      security,
      telemetry,
      uploads,
      threats,
      adminAudits,
      integrity,
    ] = await Promise.all([
      this.prisma.activityEvent.count({
        where: { createdAt: { gte: since } },
      }),
      this.prisma.securityEvent.count({
        where: { createdAt: { gte: since } },
      }),
      this.prisma.telemetryLog.count({
        where: { createdAt: { gte: since } },
      }),
      this.prisma.uploadLog.count({
        where: { createdAt: { gte: since } },
      }),
      this.prisma.threatAnalysis.count({
        where: { createdAt: { gte: since } },
      }),
      this.prisma.adminAuditLog.count({
        where: { createdAt: { gte: since } },
      }),
      this.prisma.integrityCheck.count({
        where: { checkedAt: { gte: since } },
      }),
    ]);
    return (
      activity +
      security +
      telemetry +
      uploads +
      threats +
      adminAudits +
      integrity
    );
  }

  async buildMergedCatalog(since: Date, cap: number): Promise<SiemAuditRow[]> {
    const nSources = 7;
    const perSource = Math.min(650, Math.max(80, Math.ceil(cap / nSources)));

    const [
      activity,
      security,
      telemetry,
      uploads,
      threats,
      adminAudits,
      integrity,
    ] = await Promise.all([
      this.prisma.activityEvent.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: perSource,
        include: { user: true },
      }),
      this.prisma.securityEvent.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: perSource,
        include: { user: true },
      }),
      this.prisma.telemetryLog.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: perSource,
        include: { user: true },
      }),
      this.prisma.uploadLog.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: perSource,
        include: { user: true },
      }),
      this.prisma.threatAnalysis.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: perSource,
        include: { user: true },
      }),
      this.prisma.adminAuditLog.findMany({
        where: { createdAt: { gte: since } },
        orderBy: { createdAt: 'desc' },
        take: perSource,
      }),
      this.prisma.integrityCheck.findMany({
        where: { checkedAt: { gte: since } },
        orderBy: { checkedAt: 'desc' },
        take: perSource,
        include: { user: true },
      }),
    ]);

    const rows: SiemAuditRow[] = [
      ...activity.map((e) => this.mapActivity(e)),
      ...security.map((e) => this.mapSecurity(e)),
      ...telemetry.map((e) => this.mapTelemetry(e)),
      ...uploads.map((e) => this.mapUpload(e)),
      ...threats.map((e) => this.mapThreat(e)),
      ...adminAudits.map((e) => this.mapAdminAudit(e)),
      ...integrity.map((e) => this.mapIntegrity(e)),
    ];

    rows.sort(
      (a, b) =>
        (Date.parse(b.timestamp) || 0) - (Date.parse(a.timestamp) || 0),
    );
    return rows.slice(0, cap);
  }

  async getFeed(params: {
    limit?: number;
    hours?: number;
  }): Promise<{
    items: SiemAuditRow[];
    totalApprox: number;
    syncedAt: string;
    windowHours: number;
    windowLabel: string;
  }> {
    const windowHours = Math.min(
      168,
      Math.max(6, Number(params.hours) || 72),
    );
    const limit = Math.min(
      5000,
      Math.max(50, Number(params.limit) || 2000),
    );
    const since = new Date(Date.now() - windowHours * 3600000);
    const items = await this.buildMergedCatalog(since, limit);
    const totalApprox = await this.countApproxSince(since);
    return {
      items,
      totalApprox,
      syncedAt: new Date().toISOString(),
      windowHours,
      windowLabel: `Rolling ${windowHours}h`,
    };
  }

  async streamSince(sinceInput?: string): Promise<{
    events: SiemAuditRow[];
    serverTime: string;
  }> {
    let since: Date;
    if (sinceInput) {
      since = new Date(sinceInput);
      if (Number.isNaN(since.getTime())) {
        since = new Date(Date.now() - 120000);
      }
    } else {
      since = new Date(Date.now() - 120000);
    }
    const events = await this.buildMergedCatalog(since, 300);
    return { events, serverTime: new Date().toISOString() };
  }

  filterCriteria(rows: SiemAuditRow[], crit: LogsFilterCriteriaDto): SiemAuditRow[] {
    const q = String(crit.q ?? '')
      .trim()
      .toLowerCase();
    const severity =
      crit.severity === 'All' || !crit.severity ? '' : crit.severity;
    const action =
      crit.action === 'All' || !crit.action ? '' : crit.action;
    const result =
      crit.result === 'All' || !crit.result ? '' : crit.result;
    const range = normalizeRangeToken(crit.dateRange);
    const fromTs = rangeStartMs(range);

    return rows.filter((raw) => {
      const hay = this.haystack(raw).toLowerCase();
      if (q && !hay.includes(q)) return false;
      if (severity && raw.severity !== severity) return false;
      if (action && raw.action !== action) return false;
      if (result && raw.result !== result) return false;
      if (fromTs != null) {
        const ts = Date.parse(raw.timestamp);
        if (!Number.isFinite(ts) || ts < fromTs) return false;
      }
      return true;
    });
  }

  async filterExport(crit: LogsFilterCriteriaDto): Promise<SiemAuditRow[]> {
    const range = normalizeRangeToken(crit.dateRange);
    const hours =
      range === 'today'
        ? 36
        : range === '7d'
          ? 24 * 8
          : range === '30d'
            ? 24 * 31
            : 72;
    const since = new Date(Date.now() - hours * 3600000);
    const merged = await this.buildMergedCatalog(since, 6000);
    return this.filterCriteria(merged, crit);
  }

  async search(qRaw?: string, limitRaw?: string): Promise<SiemAuditRow[]> {
    const q = String(qRaw ?? '').trim().toLowerCase();
    const limit = Math.min(500, Math.max(10, Number(limitRaw) || 80));
    const since = new Date(Date.now() - 96 * 3600000);
    const merged = await this.buildMergedCatalog(since, 3500);
    if (!q) return merged.slice(0, limit);
    return merged.filter((r) => this.haystack(r).toLowerCase().includes(q)).slice(0, limit);
  }

  private haystack(row: SiemAuditRow): string {
    return [
      row.user,
      row.email,
      row.ip,
      row.location,
      row.device,
      row.action,
      row.severity,
      row.result,
      row.timestamp,
      row.meta.sessionId,
      row.meta.category ?? '',
      row.meta.node ?? '',
      row.meta.eventRef ?? '',
    ].join(' ');
  }

  async getOverview(): Promise<Record<string, unknown>> {
    const now = Date.now();
    const since48h = new Date(now - 48 * 3600000);
    const since24h = new Date(now - 24 * 3600000);

    const merged = await this.buildMergedCatalog(since48h, 6000);

    const inCurr = (r: SiemAuditRow) =>
      (Date.parse(r.timestamp) || 0) >= since24h.getTime();
    const inPrev = (r: SiemAuditRow) => {
      const t = Date.parse(r.timestamp) || 0;
      return t >= since48h.getTime() && t < since24h.getTime();
    };

    const curr = merged.filter(inCurr);
    const prev = merged.filter(inPrev);

    const countIndexed = (xs: SiemAuditRow[]) => xs.length;
    const countFailed = (xs: SiemAuditRow[]) =>
      xs.filter((r) => r.result === 'Failed').length;
    const countBlocks = (xs: SiemAuditRow[]) =>
      xs.filter((r) => r.result === 'Blocked' || r.result === 'Denied').length;
    const countCrit = (xs: SiemAuditRow[]) =>
      xs.filter((r) => r.severity === 'Critical').length;

    const metrics = {
      indexedEvents: countIndexed(curr),
      failedAttempts: countFailed(curr),
      enforcementBlocks: countBlocks(curr),
      criticalSeverity: countCrit(curr),
      deltas: {
        indexedEvents: pctTrend(countIndexed(curr), countIndexed(prev)),
        failedAttempts: pctTrend(countFailed(curr), countFailed(prev)),
        enforcementBlocks: pctTrend(countBlocks(curr), countBlocks(prev)),
        criticalSeverity: pctTrend(countCrit(curr), countCrit(prev)),
      },
      ingestVelocityPerMin: Number(
        (countIndexed(curr) / (24 * 60)).toFixed(2),
      ),
      rollingWindowLabel: '24h vs prior 24h',
    };

    const dispositionMap = new Map<string, number>();
    for (const r of curr) {
      const k = dispositionLabel(r);
      dispositionMap.set(k, (dispositionMap.get(k) ?? 0) + 1);
    }
    const dispositionColors: Record<string, string> = {
      Allowed: '#10B981',
      Blocked: '#EF4444',
      Quarantined: '#F59E0B',
      Investigating: '#38BDF8',
      Escalated: '#F97316',
      Mitigated: '#A78BFA',
    };
    const disposition = [...dispositionMap.entries()].map(([name, value]) => ({
      name,
      value,
      color: dispositionColors[name] ?? '#94A3B8',
    }));

    const blockedAgg = new Map<
      string,
      {
        ip: string;
        country: string;
        requests: number;
        attackType: string;
        denyReason: string;
        severity: string;
        lastSeen: string;
      }
    >();

    for (const r of curr) {
      if (r.result !== 'Blocked' && r.result !== 'Denied') continue;
      if (!r.ip) continue;
      const cur = blockedAgg.get(r.ip) ?? {
        ip: r.ip,
        country: r.location || 'Unknown',
        requests: 0,
        attackType: inferAttackType(r),
        denyReason: r.meta.denyReason || r.result,
        severity: r.severity,
        lastSeen: r.timestamp,
      };
      cur.requests += 1;
      cur.lastSeen = r.timestamp;
      if (r.severity === 'Critical') cur.severity = 'Critical';
      blockedAgg.set(r.ip, cur);
    }

    const blockedSources = [...blockedAgg.values()]
      .sort((a, b) => b.requests - a.requests)
      .slice(0, 16);

    const geoMap = new Map<
      string,
      {
        country: string;
        blocked: number;
        authStress: number;
        uploads: number;
        severityScore: number;
      }
    >();

    for (const r of curr) {
      const country = r.location || 'Unknown';
      const g =
        geoMap.get(country) ??
        ({
          country,
          blocked: 0,
          authStress: 0,
          uploads: 0,
          severityScore: 0,
        } as const);

      const next = { ...g };
      if (r.result === 'Blocked' || r.result === 'Denied') next.blocked += 1;
      if (/login/i.test(r.action) && r.result === 'Failed') next.authStress += 1;
      if (/upload/i.test(r.action)) next.uploads += 1;
      if (r.severity === 'Critical') next.severityScore += 4;
      else if (r.severity === 'High') next.severityScore += 2;
      else if (r.severity === 'Medium') next.severityScore += 1;

      geoMap.set(country, next);
    }

    const geography = [...geoMap.values()]
      .filter((g) => g.severityScore >= 2 || g.blocked >= 1 || g.authStress >= 2)
      .sort((a, b) => b.severityScore - a.severityScore || b.blocked - a.blocked)
      .slice(0, 12);

    const volumeSeries = this.buildVolumeSeries(curr);

    const totalApprox24 = await this.countApproxSince(since24h);

    return {
      syncedAt: new Date().toISOString(),
      metrics,
      disposition,
      blockedSources,
      geography,
      volumeSeries,
      corpusSampleSize: curr.length,
      totalApprox24h: totalApprox24,
    };
  }

  buildVolumeSeries(rows: SiemAuditRow[]): VolumeRow[] {
    const nowHour = Math.floor(Date.now() / 3600000);
    const map = new Map<number, VolumeRow>();
    for (let h = nowHour - 23; h <= nowHour; h += 1) {
      const label = new Date(h * 3600000).toISOString().slice(11, 16);
      map.set(h, {
        name: label,
        auth: 0,
        upload: 0,
        telemetry: 0,
        ai: 0,
        threat: 0,
        api: 0,
        total: 0,
      });
    }

    for (const r of rows) {
      const ts = Date.parse(r.timestamp);
      if (!Number.isFinite(ts)) continue;
      const bh = Math.floor(ts / 3600000);
      const slot = map.get(bh);
      if (!slot) continue;
      const cat = r.meta.category ?? 'telemetry';
      if (cat === 'auth') slot.auth += 1;
      else if (cat === 'upload') slot.upload += 1;
      else if (cat === 'telemetry') slot.telemetry += 1;
      else if (cat === 'ai') slot.ai += 1;
      else if (cat === 'threat') slot.threat += 1;
      else if (cat === 'api') slot.api += 1;
      else slot.telemetry += 1;
      slot.total += 1;
    }

    return [...map.entries()]
      .sort((a, b) => a[0] - b[0])
      .map(([, v]) => v);
  }

  async getMetrics(): Promise<Record<string, unknown>> {
    const o = await this.getOverview();
    return { metrics: o.metrics, syncedAt: o.syncedAt };
  }

  async getDisposition(): Promise<Record<string, unknown>> {
    const o = await this.getOverview();
    return { slices: o.disposition };
  }

  async getGeography(): Promise<Record<string, unknown>> {
    const o = await this.getOverview();
    return { regions: o.geography };
  }

  async getBlockedSources(): Promise<Record<string, unknown>> {
    const o = await this.getOverview();
    return { sources: o.blockedSources };
  }

  async getRetention(): Promise<Record<string, unknown>> {
    const since90 = new Date(Date.now() - 90 * 86400000);
    const total = await this.countApproxSince(since90);
    const indexedBytes = total * this.approxBytesPerRow;
    const since24 = new Date(Date.now() - 24 * 3600000);
    const last24 = await this.countApproxSince(since24);

    return {
      retentionDaysIndexed: 90,
      indexedEventsApprox: total,
      indexedStorageBytesApprox: indexedBytes,
      archivedBytesApprox: Math.round(indexedBytes * 0.32),
      compressedBytesApprox: Math.round(indexedBytes * 0.21),
      ingestThroughputEpm24h: Number((last24 / (24 * 60)).toFixed(3)),
      droppedEventsApprox: 0,
      notes:
        'Dropped events require external collector counters; value is zero when not wired.',
    };
  }

  async getEventDetail(id: string): Promise<Record<string, unknown>> {
    const parsed = this.parseCompositeId(id);
    if (!parsed) throw new NotFoundException('Unknown event id');

    const { prefix, uuid } = parsed;

    if (prefix === 'ae') {
      const row = await this.prisma.activityEvent.findUnique({
        where: { id: uuid },
        include: { user: true },
      });
      if (!row) throw new NotFoundException();
      const mapped = this.mapActivity(row);
      return this.wrapDetail(mapped, row);
    }
    if (prefix === 'se') {
      const row = await this.prisma.securityEvent.findUnique({
        where: { id: uuid },
        include: { user: true },
      });
      if (!row) throw new NotFoundException();
      const mapped = this.mapSecurity(row);
      return this.wrapDetail(mapped, row);
    }
    if (prefix === 'tl') {
      const row = await this.prisma.telemetryLog.findUnique({
        where: { id: uuid },
        include: { user: true },
      });
      if (!row) throw new NotFoundException();
      const mapped = this.mapTelemetry(row);
      return this.wrapDetail(mapped, row);
    }
    if (prefix === 'ul') {
      const row = await this.prisma.uploadLog.findUnique({
        where: { id: uuid },
        include: { user: true },
      });
      if (!row) throw new NotFoundException();
      const mapped = this.mapUpload(row);
      return this.wrapDetail(mapped, row);
    }
    if (prefix === 'ta') {
      const row = await this.prisma.threatAnalysis.findUnique({
        where: { id: uuid },
        include: { user: true },
      });
      if (!row) throw new NotFoundException();
      const mapped = this.mapThreat(row);
      return this.wrapDetail(mapped, row);
    }
    if (prefix === 'aal') {
      const row = await this.prisma.adminAuditLog.findUnique({
        where: { id: uuid },
      });
      if (!row) throw new NotFoundException();
      const mapped = this.mapAdminAudit(row);
      return this.wrapDetail(mapped, row);
    }
    if (prefix === 'ic') {
      const row = await this.prisma.integrityCheck.findUnique({
        where: { id: uuid },
        include: { user: true },
      });
      if (!row) throw new NotFoundException();
      const mapped = this.mapIntegrity(row);
      return this.wrapDetail(mapped, row);
    }

    throw new NotFoundException();
  }

  private wrapDetail(
    summary: SiemAuditRow,
    raw: unknown,
  ): Record<string, unknown> {
    const meta = metaRecord((raw as { metadata?: unknown }).metadata);
    const headers = {
      'user-agent': pickStr(meta, ['userAgent', 'user-agent']),
      referer: pickStr(meta, ['referer', 'referrer']),
      'cf-ipcountry': pickStr(meta, ['countryCode', 'country']),
      trace: pickStr(meta, ['traceId', 'requestId']),
    };

    return {
      summary,
      rawPayload: raw,
      headers,
      threatScore: summary.meta.risk,
      correlation: {
        modules: this.moduleLinks(summary),
        narrative: this.correlationNarrative(summary),
      },
    };
  }

  private moduleLinks(row: SiemAuditRow): string[] {
    const modules = new Set<string>(['/admin/logs']);
    const c = row.meta.category ?? '';
    if (c === 'upload') modules.add('/admin/uploads');
    if (c === 'auth' || c === 'api') modules.add('/admin/security');
    if (c === 'ai' || c === 'threat') modules.add('/admin/ai');
    if (/SOAR|incident/i.test(row.action)) modules.add('/admin/soar');
    modules.add('/admin/analytics');
    return [...modules];
  }

  private correlationNarrative(row: SiemAuditRow): string {
    const parts: string[] = [];
    if (/fail/i.test(row.result) && /login/i.test(row.action)) {
      parts.push('Authentication stress observed');
    }
    if (row.meta.category === 'ai') parts.push('AI detection pathway engaged');
    if (row.result === 'Blocked' || row.result === 'Denied') {
      parts.push('Enforcement outcome recorded — correlate with SOAR playbooks');
    }
    if (row.meta.category === 'upload') {
      parts.push('Upload pipeline correlation — check Upload Monitoring forensics');
    }
    if (!parts.length) return 'Baseline telemetry — expand timeline with related IPs.';
    return parts.join(' · ');
  }

  private mapActivity(e: ActivityEvent & { user: User }): SiemAuditRow {
    const meta = metaRecord(e.metadata);
    const ip = pickIp(meta);
    const location =
      pickStr(meta, ['country', 'location', 'geo', 'pop']) || 'Unknown POP';
    const device =
      pickStr(meta, ['device', 'deviceId', 'ua', 'userAgent']) ||
      'Unknown UA';
    const typeLow = `${e.type} ${e.message}`.toLowerCase();
    let result: SiemAuditRow['result'] = 'Success';
    if (/block|denied|revoked|sinkhole|forbidden/.test(typeLow))
      result = 'Denied';
    else if (/fail|error|invalid|denied_login/.test(typeLow))
      result = 'Failed';

    let category = 'telemetry';
    if (/login|session|auth|token|mfa|jwt/.test(typeLow)) category = 'auth';
    else if (/upload|file/.test(typeLow)) category = 'upload';
    else if (/api|gateway|rate/.test(typeLow)) category = 'api';
    else if (/soar|playbook|incident/.test(typeLow)) category = 'threat';

    const id = `ae-${e.id}`;
    const severity = mapSeverity(e.severity);
    const sessionId =
      pickStr(meta, ['sessionId', 'sid']) || deterministicSessionId(id);

    let disposition: string | undefined;
    if (/quarantine/i.test(typeLow)) disposition = 'Quarantined';

    return {
      id,
      timestamp: e.createdAt.toISOString(),
      user: e.user.fullName ?? 'Unknown',
      email: e.user.email ?? '',
      ip,
      location,
      device,
      action: `${e.type}`,
      severity,
      result,
      meta: {
        risk: deterministicRisk(id, severity, result),
        sessionId,
        category,
        sourceType: 'activity',
        rawSource: e.source,
        disposition,
        denyReason: pickStr(meta, ['reason', 'denyReason']),
        attackType: inferAttackType({ action: e.type, result }),
        payloadPreview: e.message?.slice(0, 220),
        eventRef: e.fileId ?? undefined,
      },
    };
  }

  private mapSecurity(e: SecurityEvent & { user: User | null }): SiemAuditRow {
    const meta = metaRecord(e.metadata);
    const ip = pickIp(meta);
    const location = pickStr(meta, ['country', 'location']) || 'Unknown POP';
    const device =
      pickStr(meta, ['device', 'userAgent']) || 'Gateway sensor';
    const blob = `${e.eventType} ${e.message}`.toLowerCase();
    let result: SiemAuditRow['result'] = 'Success';
    if (/block|403|denied|forbidden|waf/.test(blob)) result = 'Denied';
    else if (/fail|invalid|lockout|401/.test(blob)) result = 'Failed';

    let category = 'api';
    if (/login|credential|session/.test(blob)) category = 'auth';
    else if (/malware|virus/.test(blob)) category = 'threat';

    const id = `se-${e.id}`;
    const severity = mapSeverity(e.severity);
    const sessionId =
      pickStr(meta, ['sessionId']) || deterministicSessionId(id);

    const userName = e.user?.fullName ?? 'External principal';
    const email = e.user?.email ?? '';

    return {
      id,
      timestamp: e.createdAt.toISOString(),
      user: userName,
      email,
      ip,
      location,
      device,
      action: `${e.eventType}`,
      severity,
      result,
      meta: {
        risk: deterministicRisk(id, severity, result),
        sessionId,
        category,
        sourceType: 'security',
        rawSource: e.source,
        denyReason: pickStr(meta, ['reason', 'rule']),
        attackType: inferAttackType({ action: e.eventType, result }),
        node: pickStr(meta, ['node', 'relay']),
        payloadPreview: e.message?.slice(0, 220),
      },
    };
  }

  private mapTelemetry(e: TelemetryLog & { user: User }): SiemAuditRow {
    const meta = metaRecord(e.metadata);
    const ip = pickIp(meta);
    const location = pickStr(meta, ['country', 'pop']) || 'Unknown POP';
    const device =
      pickStr(meta, ['device', 'component']) || 'Telemetry edge';
    const st = `${e.status} ${e.message}`.toLowerCase();
    let result: SiemAuditRow['result'] = 'Success';
    if (/fail|error|down/.test(st)) result = 'Failed';
    else if (/block/.test(st)) result = 'Blocked';

    const id = `tl-${e.id}`;
    const severity = mapSeverity(e.severity);
    const sessionId =
      pickStr(meta, ['sessionId']) || deterministicSessionId(id);

    return {
      id,
      timestamp: e.createdAt.toISOString(),
      user: e.user.fullName ?? 'Unknown',
      email: e.user.email ?? '',
      ip,
      location,
      device,
      action: `Telemetry · ${e.stage}`,
      severity,
      result,
      meta: {
        risk: deterministicRisk(id, severity, result),
        sessionId,
        category: 'telemetry',
        sourceType: 'telemetry',
        rawSource: e.source,
        node: pickStr(meta, ['node', 'relay']),
        payloadPreview: e.message?.slice(0, 220),
      },
    };
  }

  private mapUpload(e: UploadLog & { user: User }): SiemAuditRow {
    const meta = metaRecord(e.metadata);
    const ip = pickIp(meta);
    const location = pickStr(meta, ['country', 'region']) || 'Unknown POP';
    const device =
      pickStr(meta, ['channel', 'scannerId']) || 'Upload ingress';
    const st = `${e.status} ${e.message} ${e.malwareScanResult ?? ''}`.toLowerCase();
    let result: SiemAuditRow['result'] = 'Success';
    let disposition: string | undefined;
    if (/quarantine/.test(st)) {
      result = 'Blocked';
      disposition = 'Quarantined';
    } else if (/fail|error|malicious|infected/.test(st)) result = 'Blocked';
    else if (/denied/.test(st)) result = 'Denied';

    const id = `ul-${e.id}`;
    const severity =
      e.riskLevel === 'critical'
        ? 'Critical'
        : e.riskLevel === 'high'
          ? 'High'
          : e.riskLevel === 'medium'
            ? 'Medium'
            : mapSeverity('info');
    const sessionId =
      pickStr(meta, ['sessionId']) || deterministicSessionId(id);

    return {
      id,
      timestamp: e.createdAt.toISOString(),
      user: e.user.fullName ?? 'Unknown',
      email: e.user.email ?? '',
      ip,
      location,
      device,
      action: `Upload · ${e.pipelineStage}`,
      severity,
      result,
      meta: {
        risk: deterministicRisk(id, severity, result),
        sessionId,
        category: 'upload',
        sourceType: 'upload',
        rawSource: e.pipelineStage,
        disposition,
        denyReason: e.message?.slice(0, 120),
        attackType:
          e.malwareScanResult && /positive|detected/i.test(e.malwareScanResult)
            ? 'Malware'
            : 'Upload anomaly',
        node: pickStr(meta, ['relay', 'node']),
        payloadPreview: e.message?.slice(0, 220),
        eventRef: e.fileId ?? undefined,
      },
    };
  }

  private mapThreat(e: ThreatAnalysis & { user: User }): SiemAuditRow {
    const meta = metaRecord(e.indicators);
    const ip = pickIp(meta);
    const location = pickStr(meta, ['country']) || 'Unknown POP';
    const device = pickStr(meta, ['sensor']) || 'AI SOC engine';
    const suspicious = e.suspiciousBehavior || e.anomalyScore >= 72;
    const result: SiemAuditRow['result'] = suspicious ? 'Failed' : 'Success';
    const id = `ta-${e.id}`;
    let severity: SiemAuditRow['severity'] = mapSeverity('medium');
    if (e.anomalyScore >= 88 || e.classification === 'critical')
      severity = 'Critical';
    else if (e.anomalyScore >= 62 || e.classification === 'suspicious')
      severity = 'High';

    const sessionId =
      pickStr(meta, ['sessionId']) || deterministicSessionId(id);

    return {
      id,
      timestamp: e.createdAt.toISOString(),
      user: e.user.fullName ?? 'Unknown',
      email: e.user.email ?? '',
      ip,
      location,
      device,
      action: `AI Detection · ${e.classification}`,
      severity,
      result,
      meta: {
        risk: deterministicRisk(id, severity, result),
        sessionId,
        category: 'ai',
        sourceType: 'ai_monitoring',
        payloadPreview: `score=${e.anomalyScore.toFixed(1)}`,
        attackType: 'AI anomaly',
        eventRef: e.fileId ?? undefined,
      },
    };
  }

  private mapAdminAudit(e: AdminAuditLog): SiemAuditRow {
    const meta = metaRecord(e.metadata);
    const ip = e.ip ?? pickIp(meta);
    const id = `aal-${e.id}`;
    const severity = mapSeverity('high');
    const result: SiemAuditRow['result'] = 'Success';
    const sessionId = deterministicSessionId(id);

    return {
      id,
      timestamp: e.createdAt.toISOString(),
      user: e.actorEmail ?? 'SOC actor',
      email: e.actorEmail ?? '',
      ip,
      location: pickStr(meta, ['country']) || 'SOC core',
      device: e.userAgent?.slice(0, 120) ?? 'Admin console',
      action: `RBAC · ${e.action}`,
      severity,
      result,
      meta: {
        risk: deterministicRisk(id, severity, result),
        sessionId,
        category: 'auth',
        sourceType: 'admin_audit',
        payloadPreview: JSON.stringify(meta).slice(0, 220),
        eventRef: e.targetUserId ?? undefined,
      },
    };
  }

  private mapIntegrity(e: IntegrityCheck & { user: User }): SiemAuditRow {
    const meta = metaRecord(e.metadata);
    const ip = pickIp(meta);
    const id = `ic-${e.id}`;
    const passed = e.passed;
    const result: SiemAuditRow['result'] = passed ? 'Success' : 'Failed';
    const severity = passed ? mapSeverity('low') : mapSeverity('high');
    const sessionId = deterministicSessionId(id);

    return {
      id,
      timestamp: e.checkedAt.toISOString(),
      user: e.user.fullName ?? 'Unknown',
      email: e.user.email ?? '',
      ip,
      location: pickStr(meta, ['region']) || 'Forensic mesh',
      device: pickStr(meta, ['node']) || 'Integrity worker',
      action: 'Forensic · integrity verify',
      severity,
      result,
      meta: {
        risk: deterministicRisk(id, severity, result),
        sessionId,
        category: 'threat',
        sourceType: 'integrity',
        payloadPreview: `${e.storedHash.slice(0, 16)}…`,
        eventRef: e.fileId ?? undefined,
      },
    };
  }

  async listAnalystActions(): Promise<
    Array<{
      id: string;
      actor: string;
      at: string;
      kind: string;
      type: string;
      detail: string;
    }>
  > {
    const rows = await this.prisma.activityEvent.findMany({
      where: { type: { startsWith: 'SOC_AUDIT_' } },
      orderBy: { createdAt: 'desc' },
      take: 120,
      include: { user: true },
    });

    return rows.map((r) => {
      const meta = metaRecord(r.metadata);
      const kindRaw =
        typeof meta.analystKind === 'string'
          ? meta.analystKind
          : r.type.replace(/^SOC_AUDIT_/, '');
      return {
        id: r.id,
        actor:
          (typeof meta.actor === 'string' && meta.actor) ||
          r.user.email ||
          r.user.fullName,
        at: r.createdAt.toISOString(),
        kind: kindRaw,
        type: r.type,
        detail: r.message,
      };
    });
  }

  async recordAnalystAction(input: {
    actorUserId: string;
    type: string;
    logId: string;
    actor: string;
    socRole?: string;
    targetIp?: string;
    detail?: string;
  }): Promise<{ ok: boolean }> {
    const safeType = input.type.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 48);
    await this.prisma.activityEvent.create({
      data: {
        userId: input.actorUserId,
        type: `SOC_AUDIT_${safeType}`,
        severity: 'info',
        source: 'siem_audit_console',
        message: input.detail?.slice(0, 500) ?? safeType,
        metadata: {
          analystKind: input.type,
          actor: input.actor,
          socRole: input.socRole,
          targetIp: input.targetIp,
          targetLogId: input.logId,
        },
      },
    });
    return { ok: true };
  }

  async recordBulkExportAck(
    actorUserId: string,
    body: {
      format: string;
      rows?: unknown[];
      facet?: string;
      actor?: string;
      socRole?: string;
    },
  ): Promise<{ ok: boolean; acceptedAt: string }> {
    const rows = Array.isArray(body.rows) ? body.rows : [];
    await this.prisma.adminAuditLog.create({
      data: {
        actorUserId,
        actorEmail: body.actor ?? undefined,
        action: 'siem_bulk_export',
        metadata: {
          facet: body.facet,
          format: body.format,
          rowCount: rows.length,
          socRole: body.socRole,
        } as object,
      },
    });
    return { ok: true, acceptedAt: new Date().toISOString() };
  }
}

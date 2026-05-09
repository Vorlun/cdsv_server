import {
  INestApplication,
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import { PrismaClient } from '@prisma/client';

@Injectable()
export class PrismaService extends PrismaClient implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(PrismaService.name);
  private connected = false;
  private readonly maxConnectAttempts = Number(process.env.DB_CONNECT_RETRIES ?? 5);
  private readonly connectRetryDelayMs = Number(process.env.DB_CONNECT_RETRY_DELAY_MS ?? 1200);
  private static readonly REQUIRED_TABLES = [
    'User',
    'File',
    'ActivityEvent',
    'UploadLog',
    'SecurityEvent',
    'ThreatAnalysis',
    'EncryptionMetadata',
  ] as const;
  private static readonly REQUIRED_FILE_COLUMNS = [
    'originalName',
    'storedName',
    'path',
    'mimeType',
    'size',
    'uploadDate',
    'uploaderId',
    'sha256',
    'encryptionStatus',
    'malwareScanStatus',
    'integrityStatus',
    'threatScore',
    'classification',
    'telemetryStatus',
  ] as const;

  async onModuleInit(): Promise<void> {
    await this.connectWithRetry();
  }

  private async connectWithRetry(): Promise<void> {
    const attempts = Number.isFinite(this.maxConnectAttempts) && this.maxConnectAttempts > 0
      ? Math.floor(this.maxConnectAttempts)
      : 5;
    const delayMs = Number.isFinite(this.connectRetryDelayMs) && this.connectRetryDelayMs >= 0
      ? Math.floor(this.connectRetryDelayMs)
      : 1200;

    for (let attempt = 1; attempt <= attempts; attempt += 1) {
      const startedAt = Date.now();
      try {
        await this.$connect();
        this.connected = true;
        this.logger.log(
          `[BOOT] Database connected in ${Date.now() - startedAt}ms (attempt ${attempt}/${attempts})`,
        );
        // validateSchemaSync is advisory — errors are logged as warnings, never break boot
        await this.validateSchemaSync();
        return; // success — even if schema has drift warnings
      } catch (error) {
        this.connected = false;
        await this.$disconnect().catch(() => undefined);
        const message = error instanceof Error ? error.message : 'unknown error';
        const isLastAttempt = attempt === attempts;
        const retryable = this.isRetryableConnectionError(message);
        const level = isLastAttempt || !retryable ? 'error' : 'warn';
        this.logger[level](
          `[BOOT] Database health check failed (attempt ${attempt}/${attempts}): ${message}`,
          error instanceof Error && (isLastAttempt || !retryable) ? error.stack : undefined,
        );
        if (isLastAttempt || !retryable) {
          this.logger.error('[BOOT] Database unavailable; API will start in degraded read mode');
          return;
        }
        await this.sleep(delayMs);
      }
    }
  }

  private isRetryableConnectionError(message: string): boolean {
    const normalized = message.toLowerCase();
    return (
      normalized.includes("can't reach database server") ||
      normalized.includes('connection refused') ||
      normalized.includes('connection terminated') ||
      normalized.includes('timeout') ||
      normalized.includes('econnrefused')
    );
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  async reconnect(): Promise<boolean> {
    if (this.connected) return true;
    try {
      await this.$connect();
      this.connected = true;
      // Schema validation is advisory only — do not let it break the reconnect
      await this.validateSchemaSync().catch((err) => {
        this.logger.warn(`[DB] Schema check on reconnect skipped: ${err instanceof Error ? err.message : err}`);
      });
      this.logger.log('[DB] Reconnected successfully');
      return true;
    } catch (error) {
      this.connected = false;
      await this.$disconnect().catch(() => undefined);
      this.logger.error(
        `[DB] Reconnect failed: ${error instanceof Error ? error.message : 'unknown error'}`,
        error instanceof Error ? error.stack : undefined,
      );
      return false;
    }
  }

  isReady(): boolean {
    return this.connected;
  }

  async onModuleDestroy(): Promise<void> {
    if (!this.connected) return;
    await this.$disconnect();
    this.connected = false;
    this.logger.log('[SHUTDOWN] Database disconnected');
  }

  /**
   * Validates that required tables and columns exist. Logs warnings but does NOT
   * throw — a schema mismatch should not prevent the API from starting in degraded
   * mode.  Missing tables/columns will produce Prisma runtime errors only when
   * the affected endpoints are actually called, which is the correct behaviour for
   * a graduated migration rollout.
   */
  private async validateSchemaSync(): Promise<void> {
    try {
      const tableRows = await this.$queryRaw<Array<{ table_name: string }>>`
        SELECT table_name
        FROM information_schema.tables
        WHERE table_schema = 'public'
      `;
      const tables = new Set(tableRows.map((row) => row.table_name));
      const missingTables = PrismaService.REQUIRED_TABLES.filter((table) => !tables.has(table));
      if (missingTables.length > 0) {
        this.logger.warn(
          `[BOOT] Schema drift detected — missing tables: ${missingTables.join(', ')}. Run: npx prisma migrate deploy`,
        );
      }

      const rows = await this.$queryRaw<Array<{ column_name: string }>>`
        SELECT column_name
        FROM information_schema.columns
        WHERE table_schema = 'public' AND table_name = 'File'
      `;
      const present = new Set(rows.map((r) => r.column_name));
      const missing = PrismaService.REQUIRED_FILE_COLUMNS.filter((col) => !present.has(col));
      if (missing.length > 0) {
        this.logger.warn(
          `[BOOT] Schema drift detected — File table missing columns: ${missing.join(', ')}. Run: npx prisma migrate deploy`,
        );
      }

      if (missingTables.length === 0 && missing.length === 0) {
        this.logger.log('[BOOT] Prisma schema validation passed — all required tables and columns present');
      }
    } catch (schemaCheckError) {
      // Schema validation itself failing (e.g. information_schema permissions) is non-fatal
      this.logger.warn(
        `[BOOT] Schema validation query failed (non-fatal): ${schemaCheckError instanceof Error ? schemaCheckError.message : 'unknown'}`,
      );
    }
  }

  async enableShutdownHooks(app: INestApplication): Promise<void> {
    app.enableShutdownHooks();
  }
}

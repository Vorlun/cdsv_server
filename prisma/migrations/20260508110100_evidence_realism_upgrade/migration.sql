-- AlterTable
ALTER TABLE "File" ADD COLUMN "extension" TEXT;
ALTER TABLE "File" ADD COLUMN "uploadDurationMs" INTEGER;
ALTER TABLE "File" ADD COLUMN "shortDigest" TEXT;
ALTER TABLE "File" ADD COLUMN "validationAt" TIMESTAMP(3);
ALTER TABLE "File" ADD COLUMN "verifiedAt" TIMESTAMP(3);
ALTER TABLE "File" ADD COLUMN "riskScore" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "File" ADD COLUMN "integrityScore" INTEGER NOT NULL DEFAULT 100;
ALTER TABLE "File" ADD COLUMN "entropyScore" DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE "File" ADD COLUMN "heuristicConfidence" INTEGER NOT NULL DEFAULT 100;
ALTER TABLE "File" ADD COLUMN "ingestNode" TEXT NOT NULL DEFAULT 'CORE-INGEST-2';
ALTER TABLE "File" ADD COLUMN "archiveRegion" TEXT NOT NULL DEFAULT 'vault-eu-central';
ALTER TABLE "File" ADD COLUMN "vaultTier" TEXT NOT NULL DEFAULT 'encrypted-hot-archive';
ALTER TABLE "File" ADD COLUMN "relayPath" TEXT NOT NULL DEFAULT 'FTTH-UPLINK -> RELAY-EAST-01 -> VAULT-A';
ALTER TABLE "File" ADD COLUMN "socState" TEXT NOT NULL DEFAULT 'indexed';
ALTER TABLE "File" ADD COLUMN "quarantineState" TEXT NOT NULL DEFAULT 'clear';
ALTER TABLE "File" ADD COLUMN "quarantineReason" TEXT;
ALTER TABLE "File" ADD COLUMN "replicationHealth" INTEGER NOT NULL DEFAULT 99;
ALTER TABLE "File" ADD COLUMN "propagationLatency" INTEGER NOT NULL DEFAULT 24;
ALTER TABLE "File" ADD COLUMN "authTagStatus" TEXT NOT NULL DEFAULT 'validated';
ALTER TABLE "File" ADD COLUMN "lifecycleStatus" TEXT NOT NULL DEFAULT 'vault_committed';

-- CreateTable
CREATE TABLE "TelemetryLog" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "fileId" TEXT,
    "stage" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'completed',
    "severity" TEXT NOT NULL DEFAULT 'info',
    "source" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "latencyMs" INTEGER,
    "metadata" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "TelemetryLog_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "IntegrityCheck" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "fileId" TEXT,
    "storedHash" TEXT NOT NULL,
    "computedHash" TEXT NOT NULL,
    "passed" BOOLEAN NOT NULL DEFAULT true,
    "checkedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "metadata" JSONB,

    CONSTRAINT "IntegrityCheck_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SecurityAnalysis" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "fileId" TEXT,
    "riskScore" INTEGER NOT NULL,
    "riskLevel" TEXT NOT NULL,
    "integrityScore" INTEGER NOT NULL,
    "entropyScore" DOUBLE PRECISION NOT NULL,
    "heuristicConfidence" INTEGER NOT NULL,
    "archiveTrustLevel" TEXT NOT NULL,
    "indicators" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "SecurityAnalysis_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "TelemetryLog_userId_createdAt_idx" ON "TelemetryLog"("userId", "createdAt" DESC);
CREATE INDEX "TelemetryLog_fileId_createdAt_idx" ON "TelemetryLog"("fileId", "createdAt" DESC);
CREATE INDEX "TelemetryLog_stage_createdAt_idx" ON "TelemetryLog"("stage", "createdAt" DESC);
CREATE INDEX "IntegrityCheck_userId_checkedAt_idx" ON "IntegrityCheck"("userId", "checkedAt" DESC);
CREATE INDEX "IntegrityCheck_fileId_checkedAt_idx" ON "IntegrityCheck"("fileId", "checkedAt" DESC);
CREATE INDEX "SecurityAnalysis_userId_createdAt_idx" ON "SecurityAnalysis"("userId", "createdAt" DESC);
CREATE INDEX "SecurityAnalysis_fileId_createdAt_idx" ON "SecurityAnalysis"("fileId", "createdAt" DESC);
CREATE INDEX "SecurityAnalysis_riskLevel_createdAt_idx" ON "SecurityAnalysis"("riskLevel", "createdAt" DESC);

-- AddForeignKey
ALTER TABLE "TelemetryLog" ADD CONSTRAINT "TelemetryLog_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "TelemetryLog" ADD CONSTRAINT "TelemetryLog_fileId_fkey" FOREIGN KEY ("fileId") REFERENCES "File"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "IntegrityCheck" ADD CONSTRAINT "IntegrityCheck_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "IntegrityCheck" ADD CONSTRAINT "IntegrityCheck_fileId_fkey" FOREIGN KEY ("fileId") REFERENCES "File"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "SecurityAnalysis" ADD CONSTRAINT "SecurityAnalysis_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "SecurityAnalysis" ADD CONSTRAINT "SecurityAnalysis_fileId_fkey" FOREIGN KEY ("fileId") REFERENCES "File"("id") ON DELETE SET NULL ON UPDATE CASCADE;

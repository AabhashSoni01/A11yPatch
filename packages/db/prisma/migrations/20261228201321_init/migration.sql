-- CreateEnum
CREATE TYPE "ScanStatus" AS ENUM ('PENDING', 'RUNNING', 'DONE', 'FAILED', 'BLOCKED');

-- CreateEnum
CREATE TYPE "Impact" AS ENUM ('MINOR', 'MODERATE', 'SERIOUS', 'CRITICAL');

-- CreateEnum
CREATE TYPE "PatchMethod" AS ENUM ('LLM', 'HEURISTIC', 'COMPUTED');

-- CreateEnum
CREATE TYPE "PatchStatus" AS ENUM ('PROPOSED', 'INVALID', 'APPLY_FAILED', 'APPLIED');

-- CreateEnum
CREATE TYPE "ReviewLabel" AS ENUM ('CORRECT', 'ACCEPTABLE', 'WRONG', 'HARMFUL');

-- CreateTable
CREATE TABLE "Site" (
    "id" SERIAL NOT NULL,
    "url" TEXT NOT NULL,
    "host" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "rank" INTEGER,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Site_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Scan" (
    "id" SERIAL NOT NULL,
    "siteId" INTEGER NOT NULL,
    "runId" TEXT NOT NULL,
    "pageUrl" TEXT NOT NULL,
    "finalUrl" TEXT,
    "status" "ScanStatus" NOT NULL DEFAULT 'PENDING',
    "httpStatus" INTEGER,
    "error" TEXT,
    "axeVersion" TEXT,
    "snapshotPath" TEXT,
    "durationMs" INTEGER,
    "crawledAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Scan_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Violation" (
    "id" SERIAL NOT NULL,
    "scanId" INTEGER NOT NULL,
    "ruleId" TEXT NOT NULL,
    "impact" "Impact",
    "target" JSONB NOT NULL,
    "html" TEXT NOT NULL,
    "inScope" BOOLEAN NOT NULL,

    CONSTRAINT "Violation_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Patch" (
    "id" SERIAL NOT NULL,
    "violationId" INTEGER NOT NULL,
    "method" "PatchMethod" NOT NULL,
    "model" TEXT NOT NULL DEFAULT 'none',
    "promptVersion" TEXT NOT NULL DEFAULT 'none',
    "operations" JSONB,
    "status" "PatchStatus" NOT NULL,
    "error" TEXT,
    "inputTokens" INTEGER,
    "outputTokens" INTEGER,
    "latencyMs" INTEGER,
    "notionalCostUsd" DOUBLE PRECISION,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Patch_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Verification" (
    "id" SERIAL NOT NULL,
    "patchId" INTEGER NOT NULL,
    "targetFixed" BOOLEAN NOT NULL,
    "violationsBefore" INTEGER NOT NULL,
    "violationsAfter" INTEGER NOT NULL,
    "newViolations" JSONB NOT NULL,
    "screenshotDiff" DOUBLE PRECISION,
    "beforeShotPath" TEXT,
    "afterShotPath" TEXT,
    "regression" BOOLEAN NOT NULL,

    CONSTRAINT "Verification_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Review" (
    "id" SERIAL NOT NULL,
    "patchId" INTEGER NOT NULL,
    "reviewer" TEXT NOT NULL,
    "label" "ReviewLabel" NOT NULL,
    "notes" TEXT,

    CONSTRAINT "Review_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "LlmUsageDay" (
    "day" TEXT NOT NULL,
    "requests" INTEGER NOT NULL DEFAULT 0,
    "inputTokens" INTEGER NOT NULL DEFAULT 0,
    "outputTokens" INTEGER NOT NULL DEFAULT 0,

    CONSTRAINT "LlmUsageDay_pkey" PRIMARY KEY ("day")
);

-- CreateIndex
CREATE UNIQUE INDEX "Site_url_key" ON "Site"("url");

-- CreateIndex
CREATE UNIQUE INDEX "Scan_runId_pageUrl_key" ON "Scan"("runId", "pageUrl");

-- CreateIndex
CREATE UNIQUE INDEX "Patch_violationId_method_model_promptVersion_key" ON "Patch"("violationId", "method", "model", "promptVersion");

-- CreateIndex
CREATE UNIQUE INDEX "Verification_patchId_key" ON "Verification"("patchId");

-- CreateIndex
CREATE UNIQUE INDEX "Review_patchId_reviewer_key" ON "Review"("patchId", "reviewer");

-- AddForeignKey
ALTER TABLE "Scan" ADD CONSTRAINT "Scan_siteId_fkey" FOREIGN KEY ("siteId") REFERENCES "Site"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Violation" ADD CONSTRAINT "Violation_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Patch" ADD CONSTRAINT "Patch_violationId_fkey" FOREIGN KEY ("violationId") REFERENCES "Violation"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Verification" ADD CONSTRAINT "Verification_patchId_fkey" FOREIGN KEY ("patchId") REFERENCES "Patch"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Review" ADD CONSTRAINT "Review_patchId_fkey" FOREIGN KEY ("patchId") REFERENCES "Patch"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

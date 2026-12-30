import { chromium, type Response } from "playwright";
import { AxeBuilder } from "@axe-core/playwright";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { assertPublicUrl, IN_SCOPE_RULES } from "@a11ypatch/core";
import { prisma, type Prisma } from "@a11ypatch/db";
import { installSsrfGuard } from "./ssrf-guard";

// Identifiable UA: a site owner who sees us in their logs can find out who we are.
const USER_AGENT = `A11yPatchBot/0.1 (+${process.env.BOT_CONTACT_URL ?? "unset"}; accessibility research, read-only)`;

// pnpm runs scripts from apps/worker, so a relative 'snapshots' path would create
// apps/worker/snapshots. Anchor to the repo root instead (this file is apps/worker/src/).
const REPO_ROOT = fileURLToPath(new URL("../../../", import.meta.url));

// WCAG-tagged rules only. axe's default set also includes "best-practice" rules, which are not
// WCAG failures; counting them would inflate results and blur what we are allowed to claim.
const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

// String literals, not Prisma's runtime enum objects
const IMPACT: Record<string, "MINOR" | "MODERATE" | "SERIOUS" | "CRITICAL"> = {
  minor: "MINOR",
  moderate: "MODERATE",
  serious: "SERIOUS",
  critical: "CRITICAL",
};

async function main() {
  const [rawUrl, runId = "dev"] = process.argv.slice(2);
  if (!rawUrl) throw new Error("usage: scan-one <url> [runId]");
  console.log("User-Agent:", USER_AGENT);

  // Gate 1: refuse before a browser even starts. Fast, clear, and creates nothing in the DB.
  const check = await assertPublicUrl(rawUrl);
  if (!check.ok) {
    console.error(`Refused: ${check.reason}`);
    process.exitCode = 2;
    return;
  }
  const url = check.url.toString();

  const site = await prisma.site.upsert({
    where: { url: check.url.origin },
    update: {},
    create: {
      url: check.url.origin,
      host: check.url.hostname,
      source: "manual",
    },
  });

  // Idempotency key = (runId, pageUrl). Re-running reuses the same row instead of duplicating it.
  const scan = await prisma.scan.upsert({
    where: { runId_pageUrl: { runId, pageUrl: url } },
    update: { status: "RUNNING", error: null },
    create: { siteId: site.id, runId, pageUrl: url, status: "RUNNING" },
  });

  const browser = await chromium.launch();
  const started = Date.now();
  try {
    const context = await browser.newContext({
      userAgent: USER_AGENT,
      serviceWorkers: "block", // a service worker could answer requests without passing our guard
      acceptDownloads: false,
      viewport: { width: 1280, height: 800 }, // fixed: contrast and layout results depend on viewport
    });
    // Gate 2: every request the browser makes, including redirects, goes through the same check.
    const guard = await installSsrfGuard(context);
    const page = await context.newPage();

    let response: Response | null = null;
    try {
      response = await page.goto(url, { waitUntil: "load", timeout: 30_000 });
      // Best effort only: busy pages never go fully idle, and that must not fail the scan.
      await page
        .waitForLoadState("networkidle", { timeout: 5_000 })
        .catch(() => {});
    } catch (e) {
      // goto throws when the guard aborts the navigation. Only rethrowing real failures.
      if (guard.blocked.length === 0) throw e;
    }

    if (guard.blocked.length > 0) {
      await prisma.scan.update({
        where: { id: scan.id },
        data: {
          status: "BLOCKED",
          error: JSON.stringify(guard.blocked).slice(0, 2000),
          durationMs: Date.now() - started,
        },
      });
      console.error("BLOCKED by SSRF guard:", guard.blocked);
      process.exitCode = 3;
      return;
    }

    // Snapshot of the rendered DOM that axe is about to audit.
    const html = await page.content();
    const absDir = path.join(REPO_ROOT, "snapshots", runId); // where we write (OS-specific)
    await mkdir(absDir, { recursive: true });
    const snapshotPath = path.posix.join("snapshots", runId, `${scan.id}.html`); // what we store (portable '/')
    await writeFile(path.join(absDir, `${scan.id}.html`), html);

    const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();

    // One row per violating NODE, because a patch targets one element.
    const rows = results.violations.flatMap((v) =>
      v.nodes.map((n) => ({
        scanId: scan.id,
        ruleId: v.id,
        impact: v.impact ? (IMPACT[v.impact] ?? null) : null,
        target: n.target as unknown as Prisma.InputJsonValue,
        html: n.html.slice(0, 2000), // cap: a node can be an entire huge element
        inScope: IN_SCOPE_RULES.has(v.id),
      })),
    );

    // One transaction: the scan is DONE with all its violations, or nothing changed.
    await prisma.$transaction([
      prisma.violation.deleteMany({ where: { scanId: scan.id } }), // a re-run replaces, never duplicates
      prisma.violation.createMany({ data: rows }),
      prisma.scan.update({
        where: { id: scan.id },
        data: {
          status: "DONE",
          httpStatus: response?.status() ?? null,
          finalUrl: page.url(),
          snapshotPath,
          axeVersion: results.testEngine.version,
          durationMs: Date.now() - started,
        },
      }),
    ]);

    const byRule = new Map<string, number>();
    for (const r of rows) byRule.set(r.ruleId, (byRule.get(r.ruleId) ?? 0) + 1);
    console.log(
      `scan ${scan.id} DONE: ${rows.length} violation nodes (${rows.filter((r) => r.inScope).length} in scope)`,
    );
    if (guard.unresolved.length > 0)
      console.log(
        `(${guard.unresolved.length} subresource request(s) could not resolve and were skipped)`,
      );
    console.table(
      [...byRule].map(([rule, nodes]) => ({
        rule,
        nodes,
        inScope: IN_SCOPE_RULES.has(rule),
      })),
    );
  } catch (e) {
    await prisma.scan.update({
      where: { id: scan.id },
      data: { status: "FAILED", error: String(e).slice(0, 2000) },
    });
    throw e;
  } finally {
    await browser.close();
    await prisma.$disconnect();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

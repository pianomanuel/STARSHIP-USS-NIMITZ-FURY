import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";

// better-auth 1.7 removes signIn.oauth2 and moves the callback off the path
// the preview broker allowlists. Stay on 1.6 until that broker accepts the
// new callback. These advisories are the high and critical ones that remain.
export const allowedTitles = new Set([
  "better-auth: Device login approval does not show the requesting client or permissions",
  "@better-auth/drizzle-adapter: Concurrent requests can exceed rate limits on PostgreSQL",
  "better-auth: OAuth Proxy lets an attacker sign in as another user",
  "better-auth: OAuth state can be used as a Magic Link to sign in as another user",
]);

export function blockingAdvisories(report) {
  const vulnerabilities = report?.vulnerabilities;
  if (!vulnerabilities || typeof vulnerabilities !== "object") return null;
  const blocking = [];
  for (const [name, info] of Object.entries(vulnerabilities)) {
    const severity = info?.severity;
    if (severity !== "high" && severity !== "critical") continue;
    const details = (info.via ?? []).filter(
      (item) => item && typeof item === "object",
    );
    const known =
      details.length > 0 &&
      details.every((item) => allowedTitles.has(item.title));
    if (!known) blocking.push(`${severity} ${name}`);
  }
  return blocking;
}

export function auditDecision(report, status) {
  if (!report || typeof report !== "object" || Array.isArray(report)) {
    return { ok: false, reason: "npm audit did not return a report" };
  }
  if (report.error) {
    const summary =
      report.error.summary || report.error.message || "npm audit failed";
    return { ok: false, reason: summary };
  }
  if (status !== 0 && status !== 1) {
    return {
      ok: false,
      reason: `npm audit exited unexpectedly with status ${status}`,
    };
  }
  const blocking = blockingAdvisories(report);
  const totals = report.metadata?.vulnerabilities;
  if (
    blocking === null ||
    !totals ||
    typeof totals !== "object" ||
    typeof totals.total !== "number"
  ) {
    return {
      ok: false,
      reason: "npm audit returned an incomplete report",
    };
  }
  if (status === 1 && totals.total === 0) {
    return {
      ok: false,
      reason: "npm audit failed without reporting any vulnerabilities",
    };
  }
  if (blocking.length) {
    return {
      ok: false,
      reason: `Dependency audit failed:\n${blocking.join("\n")}`,
    };
  }
  return { ok: true, reason: "" };
}

function main() {
  const audit = spawnSync("npm", ["audit", "--json", "--package-lock-only"], {
    encoding: "utf8",
  });
  if (audit.error) {
    process.stderr.write(`${audit.error.message}\n`);
    process.exit(1);
  }
  const raw = audit.stdout || "";
  if (!raw.trim()) {
    process.stderr.write(audit.stderr || "npm audit produced no report\n");
    process.exit(audit.status ?? 1);
  }
  let report;
  try {
    report = JSON.parse(raw);
  } catch {
    process.stderr.write(audit.stderr || raw);
    process.exit(audit.status ?? 1);
  }
  const decision = auditDecision(report, audit.status ?? 1);
  if (!decision.ok) {
    process.stderr.write(`${decision.reason}\n`);
    process.exit(1);
  }
  process.stdout.write(
    "Dependency audit passed. The known better-auth 1.6 advisories remain until the preview broker accepts the 1.7 callback path.\n",
  );
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  main();
}

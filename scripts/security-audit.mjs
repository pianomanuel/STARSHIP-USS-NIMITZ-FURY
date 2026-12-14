import { spawnSync } from "node:child_process";

// better-auth 1.7 removes signIn.oauth2 and moves the callback off the path
// the preview broker allowlists. Stay on 1.6 until that broker accepts the
// new callback. These advisories are the ones that remain on 1.6.35.
const allowedTitles = new Set([
  "better-auth: Device login approval does not show the requesting client or permissions",
  "@better-auth/drizzle-adapter: Concurrent requests can exceed rate limits on PostgreSQL",
  "better-auth: OAuth Proxy lets an attacker sign in as another user",
  "better-auth: OAuth state can be used as a Magic Link to sign in as another user",
]);

const audit = spawnSync("npm", ["audit", "--json", "--package-lock-only"], {
  encoding: "utf8",
});
const raw = audit.stdout || "";
let report;
try {
  report = JSON.parse(raw);
} catch {
  process.stderr.write(audit.stderr || raw);
  process.exit(audit.status ?? 1);
}

const blocking = [];
for (const [name, info] of Object.entries(report.vulnerabilities ?? {})) {
  const severity = info.severity;
  if (severity !== "high" && severity !== "critical") continue;
  const details = (info.via ?? []).filter((item) => item && typeof item === "object");
  const known =
    details.length > 0 && details.every((item) => allowedTitles.has(item.title));
  if (!known) blocking.push(`${severity} ${name}`);
}

if (blocking.length) {
  process.stderr.write(`Dependency audit failed:\n${blocking.join("\n")}\n`);
  process.exit(1);
}

process.stdout.write(
  "Dependency audit passed. The known better-auth 1.6 advisories remain until the preview broker accepts the 1.7 callback path.\n",
);

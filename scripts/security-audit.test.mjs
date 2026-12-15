import assert from "node:assert/strict";
import { test } from "node:test";
import { auditDecision } from "./security-audit.mjs";

const knownVia = [
  "@better-auth/drizzle-adapter",
  {
    title:
      "better-auth: OAuth state can be used as a Magic Link to sign in as another user",
  },
  {
    title: "better-auth: OAuth Proxy lets an attacker sign in as another user",
  },
  {
    title:
      "better-auth: Device login approval does not show the requesting client or permissions",
  },
  {
    title:
      "@better-auth/drizzle-adapter: Concurrent requests can exceed rate limits on PostgreSQL",
  },
];

function report(vulnerabilities) {
  const total = Object.values(vulnerabilities).length;
  return {
    vulnerabilities,
    metadata: {
      vulnerabilities: { total },
    },
  };
}

test("known better-auth 1.6 advisories do not fail the audit", () => {
  const decision = auditDecision(
    report({
      "better-auth": { severity: "critical", via: knownVia },
      minimatch: { severity: "moderate", via: [{ title: "minimatch ReDoS" }] },
    }),
    1,
  );
  assert.equal(decision.ok, true);
});

test("an unknown high advisory still fails", () => {
  const decision = auditDecision(
    report({
      "left-pad": { severity: "high", via: [{ title: "something else" }] },
    }),
    1,
  );
  assert.equal(decision.ok, false);
  assert.match(decision.reason, /high left-pad/);
});

test("a scanner error with no vulnerability map fails closed", () => {
  const decision = auditDecision(
    {
      error: { code: "EAI_AGAIN", summary: "registry unavailable" },
      vulnerabilities: {},
    },
    1,
  );
  assert.equal(decision.ok, false);
  assert.match(decision.reason, /registry unavailable/);
});

test("a non-zero audit with no vulnerability map fails closed", () => {
  const decision = auditDecision(
    { auditReportVersion: 2, metadata: { vulnerabilities: { total: 0 } } },
    1,
  );
  assert.equal(decision.ok, false);
});

test("an unexpected npm exit status fails closed", () => {
  const decision = auditDecision(report({}), 2);
  assert.equal(decision.ok, false);
  assert.match(decision.reason, /status 2/);
});

test("a report without vulnerability totals fails closed", () => {
  const decision = auditDecision({ vulnerabilities: {} }, 0);
  assert.equal(decision.ok, false);
  assert.match(decision.reason, /incomplete report/);
});

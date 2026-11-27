"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const SKILL = path.join(__dirname, "..", "skills", "xuanjian-audit");
const TMP = fs.mkdtempSync(path.join(__dirname, "fixtures-sarif-"));
test.after(() => fs.rmSync(TMP, { recursive: true, force: true }));

function writeFile(rel, content) {
  const abs = path.join(TMP, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
  return abs;
}

const findingsDoc = {
  schema_version: 1,
  findings: [
    {
      fingerprint: "F-001",
      verdict: "confirmed",
      title: "Token compared non-constantly",
      description: "Token check uses ===",
      root_cause: "early-exit comparison",
      intended_behavior: "use timingSafeEqual",
      severity: { overall_severity: "high" },
      cwe: "CWE-208",
      cvss_vector: "CVSS:3.1/AV:N/AC:L",
      evidence: [{ file: "src/auth.js", line: 2, description: "comparison" }],
      trace: [
        { kind: "source", file: "src/auth.js", line: 1, scope: "readToken", description: "token read" },
        { kind: "sink", file: "src/auth.js", line: 2, scope: "checkToken", description: "comparison" },
      ],
    },
    { fingerprint: "F-002", verdict: "needs_validation", title: "Deployment control unknown" },
    { fingerprint: "F-003", verdict: "rejected", title: "Self-impact only" },
  ],
};

test("SARIF converter emits one result for the confirmed finding", () => {
  const input = writeFile("findings-sarif.json", JSON.stringify(findingsDoc));
  const out = execFileSync("node", [path.join(SKILL, "findings-to-sarif.cjs"), input], {
    encoding: "utf8",
  });
  const sarif = JSON.parse(out);
  assert.equal(sarif.version, "2.1.0");
  const run = sarif.runs[0];
  assert.equal(run.results.length, 1);
  assert.equal(run.properties.confirmedFindings, 1);
  assert.equal(run.properties.needsValidationFindings, 1);
  assert.equal(run.properties.rejectedFindings, 1);
  const result = run.results[0];
  assert.equal(result.level, "error");
  assert.equal(result.partialFingerprints["findingFingerprint/v1"], "F-001");
  assert.equal(result.properties.cwe, "CWE-208");
  assert.equal(result.properties.cvss_vector, "CVSS:3.1/AV:N/AC:L");
  assert.equal(result.locations[0].physicalLocation.region.startLine, 2);
  assert.equal(result.codeFlows[0].threadFlows[0].locations.length, 2);
  assert.equal(run.tool.driver.name, "xuanjian-audit");
});

test("SARIF converter writes to a file when given an output path", () => {
  const input = writeFile("findings-sarif2.json", JSON.stringify(findingsDoc));
  const output = path.join(TMP, "findings.sarif");
  const out = execFileSync("node", [path.join(SKILL, "findings-to-sarif.cjs"), input, output], {
    encoding: "utf8",
  });
  assert.match(out, /Wrote 1 result/);
  const sarif = JSON.parse(fs.readFileSync(output, "utf8"));
  assert.equal(sarif.runs[0].results.length, 1);
});

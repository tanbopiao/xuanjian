"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { execFileSync } = require("node:child_process");

const SKILL = path.join(__dirname, "..", "skills", "xuanjian-audit");
const TMP = fs.mkdtempSync(path.join(__dirname, "fixtures-"));
test.after(() => fs.rmSync(TMP, { recursive: true, force: true }));

function writeFile(rel, content) {
  const abs = path.join(TMP, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content);
  return abs;
}

function run(script, args) {
  return execFileSync("node", [path.join(SKILL, script), ...args], {
    encoding: "utf8",
  });
}
function runFails(script, args) {
  try {
    execFileSync("node", [path.join(SKILL, script), ...args], {
      encoding: "utf8",
      stdio: "pipe",
    });
  } catch (e) {
    return e;
  }
  return null;
}

// ---------- fixtures ----------
const targetCode = "const token = readConfig('auth.token');\nif (!token) throw new Error('no token');\n";
writeFile("repo/src/auth.js", targetCode);
const quoteStart = targetCode.indexOf("if (!token)");
const quoteEnd = quoteStart + "if (!token)".length;

const goodFinding = {
  fingerprint: "F-001",
  status: "confirmed",
  evidence: [
    {
      file: "src/auth.js",
      verbatim_quote: "if (!token)",
      byte_start: quoteStart,
      byte_end: quoteEnd,
      description: "token check",
    },
  ],
};
const goodFindingsDoc = { schema_version: 1, findings: [goodFinding] };
writeFile("findings-good.json", JSON.stringify(goodFindingsDoc));

const noAnchor = {
  schema_version: 1,
  findings: [
    {
      fingerprint: "F-002",
      status: "confirmed",
      evidence: [{ file: "src/auth.js", line: 2, description: "token check" }],
    },
  ],
};
writeFile("findings-no-anchor.json", JSON.stringify(noAnchor));

const wrongBytes = {
  schema_version: 1,
  findings: [
    {
      fingerprint: "F-003",
      status: "needs_validation",
      evidence: [
        {
          file: "src/auth.js",
          verbatim_quote: "if (!token)",
          byte_start: 0,
          byte_end: 11,
          description: "wrong range",
        },
      ],
    },
  ],
};
writeFile("findings-wrong-bytes.json", JSON.stringify(wrongBytes));

// ---------- validate-findings ----------
test("findings with byte-anchored verbatim evidence pass", () => {
  const out = run("validate-findings.cjs", [
    path.join(TMP, "findings-good.json"),
    "--target",
    path.join(TMP, "repo"),
  ]);
  assert.match(out, /OK/);
});

test("line-only evidence is rejected (upstream #134)", () => {
  const e = runFails("validate-findings.cjs", [
    path.join(TMP, "findings-no-anchor.json"),
    "--target",
    path.join(TMP, "repo"),
  ]);
  assert.ok(e, "validator must fail closed");
  assert.match(e.stderr, /verbatim_quote is required/);
});

test("verbatim quote not matching the byte range is rejected", () => {
  const e = runFails("validate-findings.cjs", [
    path.join(TMP, "findings-wrong-bytes.json"),
    "--target",
    path.join(TMP, "repo"),
  ]);
  assert.ok(e, "validator must fail closed");
  assert.match(e.stderr, /does not match bytes/);
});

test("missing schema_version is rejected (Nacodex #3)", () => {
  writeFile("findings-noschema.json", JSON.stringify({ findings: [goodFinding] }));
  const e = runFails("validate-findings.cjs", [
    path.join(TMP, "findings-noschema.json"),
    "--target",
    path.join(TMP, "repo"),
  ]);
  assert.ok(e, "validator must fail closed");
  assert.match(e.stderr, /schema_version is required/);
});

test("UTF-8 BOM input is parsed, not a confusing failure (Nacodex #10)", () => {
  writeFile("findings-bom.json", "\uFEFF" + JSON.stringify(goodFindingsDoc));
  const out = run("validate-findings.cjs", [
    path.join(TMP, "findings-bom.json"),
    "--target",
    path.join(TMP, "repo"),
  ]);
  assert.match(out, /OK/);
});

test("legal POSIX filenames like aux.c are accepted (Nacodex #9)", () => {
  writeFile("repo/src/aux.c", "int main() { return 0; }\n");
  const doc = {
    schema_version: 1,
    findings: [
      {
        fingerprint: "F-POSIX",
        status: "confirmed",
        evidence: [
          {
            file: "src/aux.c",
            verbatim_quote: "int main()",
            byte_start: 0,
            byte_end: 10,
            description: "entry point",
          },
        ],
      },
    ],
  };
  writeFile("findings-posix.json", JSON.stringify(doc));
  const out = run("validate-findings.cjs", [
    path.join(TMP, "findings-posix.json"),
    "--target",
    path.join(TMP, "repo"),
  ]);
  assert.match(out, /OK/);
});

// ---------- validate-coverage-ledger ----------
const artifactRel = "artifacts/harness-output.txt";
const artifactBody = "sandboxed run output\n";
writeFile(artifactRel, artifactBody);
const digest = crypto.createHash("sha256").update(artifactBody).digest("hex");

const goodUnit = {
  coverage_id: "a::b::c::d",
  status: "covered",
  result_fingerprints: ["F-001"],
  artifacts: [{ path: artifactRel, sha256: digest }],
};
writeFile("ledger-good.json", JSON.stringify({ schema_version: 1, units: [goodUnit] }));

const ghostLedger = {
  schema_version: 1,
  units: [
    {
      coverage_id: "a::b::c::d",
      status: "covered",
      artifacts: [{ path: "artifacts/does-not-exist.txt", sha256: digest }],
    },
  ],
};
writeFile("ledger-ghost.json", JSON.stringify(ghostLedger));

const digestMismatch = {
  schema_version: 1,
  units: [
    {
      coverage_id: "a::b::c::d",
      status: "covered",
      artifacts: [{ path: artifactRel, sha256: "0".repeat(64) }],
    },
  ],
};
writeFile("ledger-mismatch.json", JSON.stringify(digestMismatch));

test("ledger artifacts that exist with matching digests pass", () => {
  const out = run("validate-coverage-ledger.cjs", [
    path.join(TMP, "ledger-good.json"),
    "--root",
    TMP,
  ]);
  assert.match(out, /OK/);
});

test("ledger referencing a nonexistent artifact is rejected (upstream #158)", () => {
  const e = runFails("validate-coverage-ledger.cjs", [
    path.join(TMP, "ledger-ghost.json"),
    "--root",
    TMP,
  ]);
  assert.ok(e, "validator must fail closed");
  assert.match(e.stderr, /does not exist on disk/);
});

test("ledger artifact with wrong digest is rejected", () => {
  const e = runFails("validate-coverage-ledger.cjs", [
    path.join(TMP, "ledger-mismatch.json"),
    "--root",
    TMP,
  ]);
  assert.ok(e, "validator must fail closed");
  assert.match(e.stderr, /sha256 mismatch/);
});

// ---------- validate-cross-check (Nacodex #4) ----------
test("cross-check passes when ledger and findings agree in both directions", () => {
  const out = run("validate-cross-check.cjs", [
    path.join(TMP, "findings-good.json"),
    path.join(TMP, "ledger-good.json"),
  ]);
  assert.match(out, /OK/);
});

test("ledger fingerprint missing from findings is rejected", () => {
  const ledger = {
    schema_version: 1,
    units: [{ ...goodUnit, result_fingerprints: ["F-001", "F-GHOST"] }],
  };
  writeFile("ledger-extra-fp.json", JSON.stringify(ledger));
  const e = runFails("validate-cross-check.cjs", [
    path.join(TMP, "findings-good.json"),
    path.join(TMP, "ledger-extra-fp.json"),
  ]);
  assert.ok(e, "cross-check must fail closed");
  assert.match(e.stderr, /no matching record in findings\.json/);
});

test("findings record not linked to any ledger unit is rejected", () => {
  const ledger = {
    schema_version: 1,
    units: [{ ...goodUnit, result_fingerprints: [] }],
  };
  writeFile("ledger-no-fp.json", JSON.stringify(ledger));
  const e = runFails("validate-cross-check.cjs", [
    path.join(TMP, "findings-good.json"),
    path.join(TMP, "ledger-no-fp.json"),
  ]);
  assert.ok(e, "cross-check must fail closed");
  assert.match(e.stderr, /not linked to any ledger unit/);
});

// ---------- check-sandbox ----------
const goodSandbox = {
  no_external_network: { enforced: true, mechanism: "network namespace, loopback only" },
  empty_env_allowlist: { enforced: true, mechanism: "envc=0 + explicit allowlist" },
  read_only_target: { enforced: true, mechanism: "bind-mount ro" },
  scratch_only_writes: { enforced: true, mechanism: "tmpfs scratch, cwd-only writability" },
  resource_limits: { enforced: true, mechanism: "cgroups v2 cpu/mem/pids caps" },
};
writeFile("sandbox-good.json", JSON.stringify(goodSandbox));
writeFile("sandbox-missing.json", JSON.stringify({ no_external_network: goodSandbox.no_external_network }));
writeFile(
  "sandbox-failopen.json",
  JSON.stringify({ ...goodSandbox, resource_limits: { enforced: false, mechanism: "" } })
);

test("complete sandbox declaration passes", () => {
  const out = run("check-sandbox.cjs", [path.join(TMP, "sandbox-good.json")]);
  assert.match(out, /OK/);
});

test("missing sandbox.json fails closed (upstream #128)", () => {
  const e = runFails("check-sandbox.cjs", [path.join(TMP, "nope.json")]);
  assert.ok(e, "gate must fail closed");
  assert.match(e.stderr, /not found/);
});

test("incomplete sandbox declaration fails closed", () => {
  const e = runFails("check-sandbox.cjs", [path.join(TMP, "sandbox-missing.json")]);
  assert.ok(e, "gate must fail closed");
  assert.match(e.stderr, /missing control/);
});

test("sandbox control declared but not enforced fails closed", () => {
  const e = runFails("check-sandbox.cjs", [path.join(TMP, "sandbox-failopen.json")]);
  assert.ok(e, "gate must fail closed");
  assert.match(e.stderr, /invalid declaration/);
});

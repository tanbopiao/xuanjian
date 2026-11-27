#!/usr/bin/env node
/**
 * 玄鉴 XuanJian — cross-check validator (fail closed)
 *
 * Hardens Nacodex finding #4: each validator previously checked only its own
 * file. Nothing verified that the coverage ledger and findings.json agree.
 * This gate enforces both directions of the fingerprint match:
 *
 *   - every result fingerprint recorded in the ledger must appear as a
 *     record fingerprint in findings.json;
 *   - every record fingerprint in findings.json must be linked to at least
 *     one ledger unit's result_fingerprints.
 *
 * Usage:
 *   node validate-cross-check.cjs <findings.json> <coverage-ledger.json>
 *
 * Exit 0 = pass. Exit 1 = fail closed. Exit 2 = usage/unreadable input.
 */
"use strict";

const fs = require("fs");
const { parseJson, createErrors } = require("./shared.cjs");

function usage() {
  process.stderr.write(
    "usage: node validate-cross-check.cjs <findings.json> <coverage-ledger.json>\n"
  );
  process.exit(2);
}

const args = process.argv.slice(2);
const [findingsPath, ledgerPath] = args;
if (!findingsPath || !ledgerPath) usage();

function load(file, label) {
  if (!fs.existsSync(file)) {
    process.stderr.write(`validate-cross-check: FAIL: ${label} not found: ${file}\n`);
    process.exit(2);
  }
  try {
    return parseJson(fs.readFileSync(file, "utf8"));
  } catch (e) {
    process.stderr.write(`validate-cross-check: FAIL: ${label} is not valid JSON: ${e.message}\n`);
    process.exit(1);
  }
}

const findingsDoc = load(findingsPath, "findings.json");
const ledgerDoc = load(ledgerPath, "coverage-ledger.json");

const errors = createErrors();

const records = Array.isArray(findingsDoc) ? findingsDoc : findingsDoc.findings;
const units = Array.isArray(ledgerDoc) ? ledgerDoc : ledgerDoc.units;
if (!Array.isArray(records)) {
  process.stderr.write('validate-cross-check: FAIL: findings.json has no "findings" array\n');
  process.exit(1);
}
if (!Array.isArray(units)) {
  process.stderr.write('validate-cross-check: FAIL: coverage-ledger.json has no "units" array\n');
  process.exit(1);
}

const recordFingerprints = new Map(); // fingerprint -> [record ids]
records.forEach((r, i) => {
  const fp = r && r.fingerprint;
  if (typeof fp !== "string" || fp.length === 0) {
    errors.push(`findings[${i}]: record is missing a fingerprint`);
    return;
  }
  if (!recordFingerprints.has(fp)) recordFingerprints.set(fp, []);
  recordFingerprints.get(fp).push(r.fingerprint);
});

const ledgerFingerprints = new Set();
units.forEach((u, i) => {
  const fps = u && Array.isArray(u.result_fingerprints) ? u.result_fingerprints : [];
  fps.forEach((fp) => {
    if (typeof fp !== "string" || fp.length === 0) {
      errors.push(`units[${i}]: result_fingerprints contains a non-string entry`);
      return;
    }
    ledgerFingerprints.add(fp);
  });
});

// Direction 1: every ledger fingerprint must exist in findings.json.
for (const fp of ledgerFingerprints) {
  if (!recordFingerprints.has(fp)) {
    errors.push(`ledger fingerprint ${fp} has no matching record in findings.json`);
  }
}

// Direction 2: every findings record must be linked from the ledger.
for (const [fp] of recordFingerprints) {
  if (!ledgerFingerprints.has(fp)) {
    errors.push(`findings record ${fp} is not linked to any ledger unit's result_fingerprints`);
  }
}

if (errors.count > 0) {
  process.stderr.write(`validate-cross-check: ${errors.count} error(s), fail closed\n`);
  errors.list.forEach((e) => process.stderr.write(`  - ${e}\n`));
  process.exit(1);
}
process.stdout.write(
  `validate-cross-check: OK — ${recordFingerprints.size} record fingerprint(s) and ${ledgerFingerprints.size} ledger fingerprint(s) match in both directions\n`
);

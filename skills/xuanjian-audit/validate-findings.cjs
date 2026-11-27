#!/usr/bin/env node
/**
 * 玄鉴 XuanJian — findings validator (fail closed)
 *
 * Hardens upstream gap #134: every `confirmed` and `needs_validation` finding
 * must carry byte-anchored verbatim evidence. A `line` number alone is
 * rejected. Each verbatim quote is re-read from the target file and compared
 * byte-for-byte.
 *
 * Also absorbs Nacodex findings:
 *   #2 — per-object field cap and total work budget
 *   #3 — required schema_version
 *   #9 — path check accepts legal POSIX names (traversal/absolute only)
 *   #10 — UTF-8 BOM stripped before parsing
 *
 * Usage:
 *   node validate-findings.cjs <findings.json> --target <repo-root>
 *
 * Exit 0 = all gates pass. Exit 1 = at least one gate failed (fail closed).
 * Exit 2 = usage or unreadable input (also fail closed).
 */
"use strict";

const fs = require("fs");
const path = require("path");
const { parseJson, createErrors, isSafeRelativePath } = require("./shared.cjs");

function usage() {
  process.stderr.write(
    "usage: node validate-findings.cjs <findings.json> --target <repo-root>\n"
  );
  process.exit(2);
}

const args = process.argv.slice(2);
const findingsPath = args[0];
const targetIdx = args.indexOf("--target");
const targetRoot = targetIdx >= 0 ? args[targetIdx + 1] : null;
if (!findingsPath || !targetRoot) usage();
if (!fs.existsSync(findingsPath)) usage();
if (!fs.existsSync(targetRoot)) usage();

// Nacodex #2: work budget, aligned with the ledger validator.
const LIMITS = Object.freeze({
  inputBytes: 5 * 1024 * 1024,
  nestingDepth: 64,
  arrayItems: 1000,
  objectFields: 1000,
  totalValues: 500000,
});

let raw;
try {
  raw = fs.readFileSync(findingsPath);
} catch (e) {
  process.stderr.write(`validate-findings: FAIL: cannot read input: ${e.message}\n`);
  process.exit(2);
}
if (raw.length > LIMITS.inputBytes) {
  process.stderr.write(`validate-findings: FAIL: input exceeds ${LIMITS.inputBytes} bytes\n`);
  process.exit(1);
}

let doc;
try {
  doc = parseJson(raw.toString("utf8"));
} catch (e) {
  process.stderr.write(`validate-findings: FAIL: findings file is not valid JSON: ${e.message}\n`);
  process.exit(1);
}

const errors = createErrors();

// Nacodex #3: schema_version is required (object form: { schema_version, findings }).
if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
  process.stderr.write("validate-findings: FAIL: findings.json must be an object with schema_version and findings\n");
  process.exit(1);
}
if (!Number.isInteger(doc.schema_version) || doc.schema_version < 1) {
  errors.push("schema_version is required (positive integer); prior-run compatibility depends on it");
}
const findings = doc.findings;
if (!Array.isArray(findings)) {
  process.stderr.write('validate-findings: FAIL: "findings" must be a JSON array of records\n');
  process.exit(1);
}
if (findings.length > LIMITS.arrayItems) {
  process.stderr.write(`validate-findings: FAIL: findings exceed ${LIMITS.arrayItems} records\n`);
  process.exit(1);
}

// Nacodex #2: total value budget across the document.
let totalValues = 0;
function countValues(v, depth) {
  if (depth > LIMITS.nestingDepth) {
    errors.push(`nesting exceeds ${LIMITS.nestingDepth} levels`);
    return;
  }
  totalValues++;
  if (totalValues > LIMITS.totalValues) {
    errors.push(`document exceeds ${LIMITS.totalValues} total values`);
    return;
  }
  if (Array.isArray(v)) {
    v.forEach((x) => countValues(x, depth + 1));
  } else if (v && typeof v === "object") {
    const keys = Object.keys(v);
    if (keys.length > LIMITS.objectFields) {
      errors.push(`object exceeds ${LIMITS.objectFields} fields`);
    }
    keys.forEach((k) => countValues(v[k], depth + 1));
  }
}
countValues(doc, 0);

function checkEvidenceAnchor(finding, idx) {
  const status = finding && finding.status;
  if (status !== "confirmed" && status !== "needs_validation") return;
  const id = finding.fingerprint || finding.id || `findings[${idx}]`;
  const evidence = finding.evidence;
  if (!Array.isArray(evidence) || evidence.length === 0) {
    errors.push(`${id}: status "${status}" requires at least one evidence item`);
    return;
  }
  evidence.forEach((ev, j) => {
    const tag = `${id}.evidence[${j}]`;
    if (!ev || typeof ev !== "object") {
      errors.push(`${tag}: evidence item must be an object`);
      return;
    }
    const { file, verbatim_quote, byte_start, byte_end } = ev;
    if (typeof verbatim_quote !== "string" || verbatim_quote.length === 0) {
      errors.push(`${tag}: verbatim_quote is required and must be a non-empty string (line alone is not evidence)`);
      return;
    }
    if (!Number.isInteger(byte_start) || !Number.isInteger(byte_end) ||
        byte_start < 0 || byte_end <= byte_start) {
      errors.push(`${tag}: byte_start/byte_end are required integers with 0 <= byte_start < byte_end`);
      return;
    }
    if (typeof file !== "string" || file.length === 0) {
      errors.push(`${tag}: file is required`);
      return;
    }
    if (!isSafeRelativePath(file)) {
      errors.push(`${tag}: file must be a repository-relative path without traversal`);
      return;
    }
    const abs = path.join(targetRoot, file);
    let buf;
    try {
      buf = fs.readFileSync(abs);
    } catch (e) {
      errors.push(`${tag}: cannot read target file ${file}: ${e.message}`);
      return;
    }
    if (byte_end > buf.length) {
      errors.push(`${tag}: byte_end ${byte_end} exceeds file size ${buf.length} (${file})`);
      return;
    }
    const actual = buf.toString("utf8", byte_start, byte_end);
    if (actual !== verbatim_quote) {
      errors.push(`${tag}: verbatim_quote does not match bytes [${byte_start}, ${byte_end}) of ${file}`);
    }
  });
}

findings.forEach((f, i) => checkEvidenceAnchor(f, i));

if (errors.count > 0) {
  process.stderr.write(`validate-findings: ${errors.count} error(s), fail closed\n`);
  errors.list.forEach((e) => process.stderr.write(`  - ${e}\n`));
  process.exit(1);
}
process.stdout.write(
  `validate-findings: OK — ${findings.length} record(s), schema v${doc.schema_version}, all evidence byte-anchored and verified against target\n`
);

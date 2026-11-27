#!/usr/bin/env node
/**
 * 玄鉴 XuanJian — findings validator (fail closed)
 *
 * Hardens upstream gap #134: every `confirmed` and `needs_validation` finding
 * must carry byte-anchored verbatim evidence. A `line` number alone is
 * rejected. Each verbatim quote is re-read from the target file and compared
 * byte-for-byte.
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

function fail(msg) {
  process.stderr.write(`validate-findings: FAIL: ${msg}\n`);
  process.exit(1);
}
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

let doc;
try {
  doc = JSON.parse(fs.readFileSync(findingsPath, "utf8"));
} catch (e) {
  fail(`findings file is not valid JSON: ${e.message}`);
}
const findings = Array.isArray(doc) ? doc : doc.findings;
if (!Array.isArray(findings)) fail("findings.json must be a JSON array of records");

const errors = [];
const MAX_ERRORS = 100;
function err(msg) {
  if (errors.length < MAX_ERRORS) errors.push(msg);
}

function checkEvidenceAnchor(finding, idx) {
  const status = finding && finding.status;
  if (status !== "confirmed" && status !== "needs_validation") return;
  const id = finding.fingerprint || finding.id || `findings[${idx}]`;
  const evidence = finding.evidence;
  if (!Array.isArray(evidence) || evidence.length === 0) {
    err(`${id}: status "${status}" requires at least one evidence item`);
    return;
  }
  evidence.forEach((ev, j) => {
    const tag = `${id}.evidence[${j}]`;
    if (!ev || typeof ev !== "object") {
      err(`${tag}: evidence item must be an object`);
      return;
    }
    const { file, verbatim_quote, byte_start, byte_end } = ev;
    if (typeof verbatim_quote !== "string" || verbatim_quote.length === 0) {
      err(`${tag}: verbatim_quote is required and must be a non-empty string (line alone is not evidence)`);
      return;
    }
    if (!Number.isInteger(byte_start) || !Number.isInteger(byte_end) ||
        byte_start < 0 || byte_end <= byte_start) {
      err(`${tag}: byte_start/byte_end are required integers with 0 <= byte_start < byte_end`);
      return;
    }
    if (typeof file !== "string" || file.length === 0) {
      err(`${tag}: file is required`);
      return;
    }
    if (path.isAbsolute(file) || file.split(/[\\/]/).includes("..")) {
      err(`${tag}: file must be a repository-relative path without ".."`);
      return;
    }
    const abs = path.join(targetRoot, file);
    let buf;
    try {
      buf = fs.readFileSync(abs);
    } catch (e) {
      err(`${tag}: cannot read target file ${file}: ${e.message}`);
      return;
    }
    if (byte_end > buf.length) {
      err(`${tag}: byte_end ${byte_end} exceeds file size ${buf.length} (${file})`);
      return;
    }
    const actual = buf.toString("utf8", byte_start, byte_end);
    if (actual !== verbatim_quote) {
      err(`${tag}: verbatim_quote does not match bytes [${byte_start}, ${byte_end}) of ${file}`);
    }
  });
}

findings.forEach((f, i) => checkEvidenceAnchor(f, i));

if (errors.length > 0) {
  process.stderr.write(`validate-findings: ${errors.length} error(s), fail closed\n`);
  errors.forEach((e) => process.stderr.write(`  - ${e}\n`));
  process.exit(1);
}
process.stdout.write(
  `validate-findings: OK — ${findings.length} record(s), all evidence byte-anchored and verified against target\n`
);

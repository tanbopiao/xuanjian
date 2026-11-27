#!/usr/bin/env node
/**
 * 玄鉴 XuanJian — coverage ledger validator (fail closed)
 *
 * Hardens upstream gap #158: every artifact referenced by the ledger must
 * EXIST on disk at validation time, and its SHA-256 digest must match the
 * recorded value. A path that merely looks right is not evidence.
 *
 * Also absorbs Nacodex findings:
 *   #3 — required schema_version
 *   #10 — UTF-8 BOM stripped before parsing
 *
 * Usage:
 *   node validate-coverage-ledger.cjs <coverage-ledger.json> [--root <dir>]
 *
 * The ledger is an object: { "schema_version": 1, "units": [ ... ] }.
 * Artifact paths are resolved relative to --root (default: the directory
 * containing the ledger file).
 *
 * Exit 0 = pass. Exit 1 = fail closed. Exit 2 = usage/unreadable input.
 */
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { parseJson, createErrors, isSafeRelativePath } = require("./shared.cjs");

function usage() {
  process.stderr.write(
    "usage: node validate-coverage-ledger.cjs <coverage-ledger.json> [--root <dir>]\n"
  );
  process.exit(2);
}

const args = process.argv.slice(2);
const ledgerPath = args[0];
const rootIdx = args.indexOf("--root");
const root = rootIdx >= 0 ? args[rootIdx + 1] : path.dirname(path.resolve(ledgerPath));
if (!ledgerPath || !fs.existsSync(ledgerPath)) usage();
if (!fs.existsSync(root)) usage();

const LIMITS = Object.freeze({
  inputBytes: 5 * 1024 * 1024,
  maxUnits: 10000,
});

let raw;
try {
  raw = fs.readFileSync(ledgerPath);
} catch (e) {
  process.stderr.write(`validate-coverage-ledger: FAIL: cannot read input: ${e.message}\n`);
  process.exit(2);
}
if (raw.length > LIMITS.inputBytes) {
  process.stderr.write(`validate-coverage-ledger: FAIL: input exceeds ${LIMITS.inputBytes} bytes\n`);
  process.exit(1);
}

let doc;
try {
  doc = parseJson(raw.toString("utf8"));
} catch (e) {
  process.stderr.write(`validate-coverage-ledger: FAIL: ledger is not valid JSON: ${e.message}\n`);
  process.exit(1);
}
if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
  process.stderr.write('validate-coverage-ledger: FAIL: ledger must be an object with schema_version and units\n');
  process.exit(1);
}
const errors = createErrors();
if (!Number.isInteger(doc.schema_version) || doc.schema_version < 1) {
  errors.push("schema_version is required (positive integer); prior-run compatibility depends on it");
}
const units = doc.units;
if (!Array.isArray(units)) {
  process.stderr.write('validate-coverage-ledger: FAIL: "units" must be a JSON array\n');
  process.exit(1);
}
if (units.length > LIMITS.maxUnits) {
  process.stderr.write(`validate-coverage-ledger: FAIL: ledger exceeds ${LIMITS.maxUnits} units\n`);
  process.exit(1);
}

// Duplicate coverage_id check (upstream rule).
const seen = new Map();
let artifactCount = 0;

units.forEach((u, i) => {
  const id = u && u.coverage_id ? u.coverage_id : `units[${i}]`;
  if (!u || typeof u !== "object") {
    errors.push(`${id}: unit must be an object`);
    return;
  }
  if (typeof u.coverage_id !== "string" || u.coverage_id.length === 0) {
    errors.push(`${id}: coverage_id is required`);
  } else if (seen.has(u.coverage_id)) {
    errors.push(`${id}: duplicate coverage_id (first seen at ${seen.get(u.coverage_id)})`);
  } else {
    seen.set(u.coverage_id, `units[${i}]`);
  }

  const artifacts = u.artifacts;
  if (artifacts === undefined) return;
  if (!Array.isArray(artifacts)) {
    errors.push(`${id}: artifacts must be an array`);
    return;
  }
  artifacts.forEach((a, j) => {
    const tag = `${id}.artifacts[${j}]`;
    if (!a || typeof a !== "object") {
      errors.push(`${tag}: artifact must be an object with path and sha256`);
      return;
    }
    const rel = a.path !== undefined ? a.path : a.p;
    if (typeof rel !== "string" || rel.length === 0) {
      errors.push(`${tag}: artifact path is required`);
      return;
    }
    if (!isSafeRelativePath(rel)) {
      errors.push(`${tag}: artifact path must be relative without traversal`);
      return;
    }
    const abs = path.join(root, rel);
    let buf;
    try {
      buf = fs.readFileSync(abs);
    } catch (e) {
      errors.push(`${tag}: artifact does not exist on disk: ${rel} (${e.code || e.message})`);
      return;
    }
    artifactCount++;
    if (typeof a.sha256 !== "string" || a.sha256.length === 0) {
      errors.push(`${tag}: sha256 digest is required for artifact ${rel}`);
      return;
    }
    const actual = crypto.createHash("sha256").update(buf).digest("hex");
    if (actual.toLowerCase() !== a.sha256.toLowerCase()) {
      errors.push(`${tag}: sha256 mismatch for ${rel} (ledger says ${a.sha256}, disk says ${actual})`);
    }
  });
});

if (errors.count > 0) {
  process.stderr.write(`validate-coverage-ledger: ${errors.count} error(s), fail closed\n`);
  errors.list.forEach((e) => process.stderr.write(`  - ${e}\n`));
  process.exit(1);
}
process.stdout.write(
  `validate-coverage-ledger: OK — ${units.length} unit(s), ${artifactCount} artifact(s) verified on disk with matching digests\n`
);

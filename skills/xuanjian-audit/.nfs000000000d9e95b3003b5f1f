#!/usr/bin/env node
/**
 * 玄鉴 XuanJian — coverage ledger validator (fail closed)
 *
 * Hardens upstream gap #158: every artifact referenced by the ledger must
 * EXIST on disk at validation time, and its SHA-256 digest must match the
 * recorded value. A path that merely looks right is not evidence.
 *
 * Usage:
 *   node validate-coverage-ledger.cjs <coverage-ledger.json> [--root <dir>]
 *
 * Artifact paths are resolved relative to --root (default: the directory
 * containing the ledger file).
 *
 * Exit 0 = pass. Exit 1 = fail closed. Exit 2 = usage/unreadable input.
 */
"use strict";

const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

function fail(msg) {
  process.stderr.write(`validate-coverage-ledger: FAIL: ${msg}\n`);
  process.exit(1);
}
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

let units;
try {
  units = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
} catch (e) {
  fail(`ledger is not valid JSON: ${e.message}`);
}
if (!Array.isArray(units)) fail("coverage-ledger.json must be a top-level JSON array of units");

const MAX_UNITS = 10000;
if (units.length > MAX_UNITS) fail(`ledger exceeds ${MAX_UNITS} units`);

const errors = [];
const MAX_ERRORS = 100;
function err(msg) {
  if (errors.length < MAX_ERRORS) errors.push(msg);
}

// Duplicate coverage_id check (upstream rule).
const seen = new Map();
let artifactCount = 0;

units.forEach((u, i) => {
  const id = u && u.coverage_id ? u.coverage_id : `units[${i}]`;
  if (!u || typeof u !== "object") {
    err(`${id}: unit must be an object`);
    return;
  }
  if (typeof u.coverage_id !== "string" || u.coverage_id.length === 0) {
    err(`${id}: coverage_id is required`);
  } else if (seen.has(u.coverage_id)) {
    err(`${id}: duplicate coverage_id (first seen at ${seen.get(u.coverage_id)})`);
  } else {
    seen.set(u.coverage_id, `units[${i}]`);
  }

  const artifacts = u.artifacts;
  if (artifacts === undefined) return;
  if (!Array.isArray(artifacts)) {
    err(`${id}: artifacts must be an array`);
    return;
  }
  artifacts.forEach((a, j) => {
    const tag = `${id}.artifacts[${j}]`;
    if (!a || typeof a !== "object") {
      err(`${tag}: artifact must be an object with path and sha256`);
      return;
    }
    const { p, path: p2, sha256 } = a;
    const rel = p || p2;
    if (typeof rel !== "string" || rel.length === 0) {
      err(`${tag}: artifact path is required`);
      return;
    }
    if (path.isAbsolute(rel) || rel.split(/[\\/]/).includes("..")) {
      err(`${tag}: artifact path must be relative without ".."`);
      return;
    }
    const abs = path.join(root, rel);
    let buf;
    try {
      buf = fs.readFileSync(abs);
    } catch (e) {
      err(`${tag}: artifact does not exist on disk: ${rel} (${e.code || e.message})`);
      return;
    }
    artifactCount++;
    if (typeof sha256 !== "string" || sha256.length === 0) {
      err(`${tag}: sha256 digest is required for artifact ${rel}`);
      return;
    }
    const actual = crypto.createHash("sha256").update(buf).digest("hex");
    if (actual.toLowerCase() !== sha256.toLowerCase()) {
      err(`${tag}: sha256 mismatch for ${rel} (ledger says ${sha256}, disk says ${actual})`);
    }
  });
});

if (errors.length > 0) {
  process.stderr.write(`validate-coverage-ledger: ${errors.length} error(s), fail closed\n`);
  errors.forEach((e) => process.stderr.write(`  - ${e}\n`));
  process.exit(1);
}
process.stdout.write(
  `validate-coverage-ledger: OK — ${units.length} unit(s), ${artifactCount} artifact(s) verified on disk with matching digests\n`
);

#!/usr/bin/env node
/**
 * 玄鉴 XuanJian — sandbox declaration gate (fail closed)
 *
 * Hardens upstream gap #128 (real incident: an agent wiped a user home
 * directory because sandbox constraints were prose-only). Any run that
 * executed target-controlled code must declare every required control in
 * sandbox.json. A missing, incomplete, or invalid declaration is fail-closed:
 * findings from that run cannot be `confirmed`.
 *
 * Usage:
 *   node check-sandbox.cjs <sandbox.json>
 *
 * Required controls (each: { "enforced": true, "mechanism": "<non-empty>" }):
 *   no_external_network, empty_env_allowlist, read_only_target,
 *   scratch_only_writes, resource_limits
 *
 * Exit 0 = all controls declared and enforced.
 * Exit 1 = fail closed. Exit 2 = usage/unreadable input.
 */
"use strict";

const fs = require("fs");

const REQUIRED = [
  "no_external_network",
  "empty_env_allowlist",
  "read_only_target",
  "scratch_only_writes",
  "resource_limits",
];

function fail(msg) {
  process.stderr.write(`check-sandbox: FAIL: ${msg}\n`);
  process.exit(1);
}

const args = process.argv.slice(2);
const sandboxPath = args[0];
if (!sandboxPath) {
  process.stderr.write("usage: node check-sandbox.cjs <sandbox.json>\n");
  process.exit(2);
}
if (!fs.existsSync(sandboxPath)) {
  fail(`sandbox.json not found at ${sandboxPath} — a run that executed target-controlled code without a sandbox declaration cannot produce confirmed findings`);
}

let doc;
try {
  doc = JSON.parse(fs.readFileSync(sandboxPath, "utf8"));
} catch (e) {
  fail(`sandbox.json is not valid JSON: ${e.message}`);
}
if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
  fail("sandbox.json must be a JSON object");
}

const missing = [];
const invalid = [];
REQUIRED.forEach((key) => {
  const c = doc[key];
  if (c === undefined) {
    missing.push(key);
    return;
  }
  if (!c || typeof c !== "object" || c.enforced !== true ||
      typeof c.mechanism !== "string" || c.mechanism.trim().length === 0) {
    invalid.push(`${key} (must be { "enforced": true, "mechanism": "<how>" })`);
  }
});

if (missing.length > 0) {
  process.stderr.write(`check-sandbox: missing control(s): ${missing.join(", ")}\n`);
}
if (invalid.length > 0) {
  process.stderr.write(`check-sandbox: invalid declaration(s): ${invalid.join("; ")}\n`);
}
if (missing.length > 0 || invalid.length > 0) {
  process.stderr.write("check-sandbox: fail closed — findings from this run may only be needs_validation\n");
  process.exit(1);
}
process.stdout.write(
  `check-sandbox: OK — all ${REQUIRED.length} controls declared and enforced\n`
);

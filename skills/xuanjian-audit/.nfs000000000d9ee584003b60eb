"use strict";
/**
 * 玄鉴 XuanJian — shared validator helpers.
 *
 * Nacodex finding #5: security-critical input helpers must not be duplicated
 * across validators (they drift). This module is the single home for the
 * BOM-stripping parser, the bounded error collector, and the safe-path check.
 */

/** Strip a leading UTF-8 BOM (Nacodex #10) so valid input fails with a clear message. */
function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** Parse JSON with BOM tolerance; throws on invalid input. */
function parseJson(text) {
  return JSON.parse(stripBom(text));
}

/**
 * Bounded error collector (cap 100, matching upstream convention).
 */
function createErrors() {
  const list = [];
  return {
    push(msg) {
      if (list.length < 100) list.push(msg);
    },
    get count() {
      return list.length;
    },
    get list() {
      return list;
    },
  };
}

/**
 * Safe-path check (Nacodex #9): reject only absolute paths and traversal.
 * Legal POSIX names (aux.c, nul.go, names containing ':', trailing dots)
 * are accepted — upstream rejected them and broke real findings.
 */
function isSafeRelativePath(rel) {
  if (typeof rel !== "string" || rel.length === 0) return false;
  if (/^[a-zA-Z]:[\\/]/.test(rel) || rel.startsWith("\\\\")) return false; // drive/UNC absolute
  if (rel.startsWith("/")) return false; // POSIX absolute
  return !rel.split(/[\\/]/).includes("..");
}

module.exports = { stripBom, parseJson, createErrors, isSafeRelativePath };

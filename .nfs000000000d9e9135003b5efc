# 玄鉴 XuanJian

**A security-audit skill where every finding must prove itself.**

玄鉴（XuanJian，"the mirror that reveals"）is a hard fork of
[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)
(upstream last commit 2026-09-14), rebuilt around one principle:

> **A finding without a byte-anchored verbatim quote is not a finding.**

## Why fork

The upstream repo accumulated 65+ pull requests and 160+ issues in 42 days
with zero merges and zero maintainer responses — a live study in what happens
when agent-generated output outpaces human review capacity. The community
identified the right fixes; nobody was left to land them. 玄鉴 exists to land
them.

## What's different from upstream

| Gap (upstream issue) | 玄鉴 fix |
| --- | --- |
| Findings may cite evidence without byte anchoring (#134) | `validate-findings.cjs` **requires** `verbatim_quote` + `byte_start`/`byte_end` for every finding; `line` alone is rejected |
| Coverage ledger accepts artifacts that don't exist (#158) | `validate-coverage-ledger.cjs` verifies every referenced artifact **exists on disk** and its SHA-256 matches the recorded digest |
| Sandbox constraints are prose-only (#128) | `check-sandbox.cjs` is a **fail-closed** machine gate: no sandbox declaration → audit cannot reach `confirmed` |
| No governance files (#154) | CONTRIBUTING, SECURITY, issue templates, CI all shipped |

## Repository layout

```
skills/xuanjian-audit/     the audit skill (methodology + validators + schema)
.github/                   issue templates + CI
tests/                     validator self-tests
docs/ABSORPTION-LEDGER.md  every absorbed upstream issue/PR, tracked
```

## Usage

```bash
node skills/xuanjian-audit/validate-findings.cjs <output-dir>/findings.json
node skills/xuanjian-audit/validate-coverage-ledger.cjs <output-dir>/coverage-ledger.json
node skills/xuanjian-audit/check-sandbox.cjs <output-dir>/sandbox.json
```

All three must pass before any finding may be marked `confirmed`.

## License

MIT — see [LICENSE](LICENSE) (original Cloudflare copyright preserved) and
[NOTICE](NOTICE) for fork provenance.

## Acknowledgments

The upstream community — especially the authors of upstream issues #114,
#128, #134, #152, #154, #158 — identified every gap fixed here. This fork is
built on their work.

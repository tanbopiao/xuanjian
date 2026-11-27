# Absorption Ledger

Every upstream issue and PR this fork absorbs, with its disposition. Append
only; never rewrite history.

| Upstream ref | Topic | Disposition | 玄鉴 artifact |
| --- | --- | --- | --- |
| #134 | Findings lack byte-anchored verbatim evidence | ABSORBED (phase 1) | `validate-findings.cjs` |
| #158 | Coverage validator accepts nonexistent artifacts | ABSORBED (phase 1) | `validate-coverage-ledger.cjs` |
| #128 | Sandbox constraints prose-only, fail-open | ABSORBED (phase 1) | `check-sandbox.cjs` |
| #154 | Missing governance files | ABSORBED (phase 1) | CONTRIBUTING/SECURITY/templates/CI |
| #160 | `confirmed` semantics deadlock without sandbox | ABSORBED (phase 1) | Evidence contract §3 |
| #117 | Windows validators broken | PENDING (phase 2) | — |
| #135 | Archival validator reuse flaw + Windows | PENDING (phase 2) | — |
| #152 | Nacodex independent audit, 10 findings | PENDING (phase 2) | — |
| #148 | Security review | PENDING (phase 2) | — |
| #114 | Meta: 65 PRs, 42 days, zero merges | REFERENCE | Full triage matrix (phase 2) |
| PR #155 | Governance four-piece | ABSORBED (phase 1) | governance files |
| verbatim PR (per #134) | Require verbatim quotes with --target | ABSORBED (phase 1) | `validate-findings.cjs` |
| PRs #25/#26/#48 | Artifact existence checks | ABSORBED (phase 1) | `validate-coverage-ledger.cjs` |
| fail-closed PR (per #128) | Fail closed when sandbox missing | ABSORBED (phase 1) | `check-sandbox.cjs` |
| Nacodex #1 | Report text copies target strings unescaped | ADOPTED (phase 2, rule) | SKILL.md untrusted-content rule |
| Nacodex #2 | Findings validator lacks field caps / work budget | ABSORBED (phase 2) | `validate-findings.cjs` LIMITS |
| Nacodex #3 | No schema_version in run files | ABSORBED (phase 2) | both validators require it |
| Nacodex #4 | No cross-check between ledger and findings | ABSORBED (phase 2) | `validate-cross-check.cjs` |
| Nacodex #5 | Duplicated security-critical helpers | ABSORBED (phase 2) | `shared.cjs` |
| Nacodex #6 | Validators refuse all input on Windows | RESOLVED-BY-DESIGN (phase 2) | 玄鉴 validators use plain reads, no O_NOFOLLOW dependency |
| Nacodex #7 | No untrusted-content statement | ABSORBED (phase 2) | SKILL.md hard rule |
| Nacodex #8 | No secret masking rule | ABSORBED (phase 2) | SKILL.md hard rule |
| Nacodex #9 | Safe-path check rejects valid POSIX names | RESOLVED-BY-DESIGN (phase 2) | `shared.cjs` isSafeRelativePath |
| Nacodex #10 | BOM makes valid input fail confusingly | ABSORBED (phase 2) | `shared.cjs` stripBom |
| PR #8 | findings.json → SARIF 2.1.0 converter | ABSORBED (phase 2) | `findings-to-sarif.cjs` |
| PR #140 | Timing side-channel credential checks | ABSORBED (phase 2) | ATTACK-CLASSES.md |
| PR #90 | CWE / CVSS / references fields | ABSORBED (phase 2) | report-schema.json + converter pass-through |
| remaining 60+ PRs | various | PENDING triage (phase 2) | triage matrix |

## Publication record (append-only)

- **2026-11-28** — XuanJian published as `tanbopiao/xuanjian` (public, topics: security/audit/llm-agents/sarif/hard-fork/code-review), 4 commits (94621fd → b4888ed). Fork announcement issue opened upstream: cloudflare/security-audit-skill#171 (invitation to all PR/issue authors; @-mentions limited to #114 author, Nacodex auditor, and 5 most prolific contributors). Triage-matrix summary comment posted on upstream #114. Authorized by ZONGYUAN 2026-11-28 "现在就推，对所有参与者邀约".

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
| remaining 60+ PRs | various | PENDING triage (phase 2) | triage matrix |

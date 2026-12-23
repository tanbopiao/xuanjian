# 玄鉴 XuanJian

![upstream](https://github.com/cloudflare/security-audit-skill) · license `MIT` · community preservation fork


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
| No cross-check between ledger and findings (Nacodex #4) | `validate-cross-check.cjs` matches fingerprints in both directions |
| No untrusted-content statement / secret masking (Nacodex #7/#8) | Hard rules in SKILL.md, binding on every prompt and artifact |
| Windows: validators refuse all input (Nacodex #6) | Resolved by design — no O_NOFOLLOW dependency; CI runs on windows-latest |

## Repository layout

```
skills/xuanjian-audit/     the audit skill (methodology + validators + schema)
.github/                   issue templates + CI
tests/                     validator self-tests
docs/ABSORPTION-LEDGER.md  every absorbed upstream issue/PR, tracked
```

## Usage

```bash
node skills/xuanjian-audit/validate-findings.cjs <output-dir>/findings.json --target <repo-root>
node skills/xuanjian-audit/validate-coverage-ledger.cjs <output-dir>/coverage-ledger.json --root <output-dir>
node skills/xuanjian-audit/validate-cross-check.cjs <output-dir>/findings.json <output-dir>/coverage-ledger.json
node skills/xuanjian-audit/check-sandbox.cjs <output-dir>/sandbox.json
```

All four must pass before any finding may be marked `confirmed`.

## License

MIT — see [LICENSE](LICENSE) (original Cloudflare copyright preserved) and
[NOTICE](NOTICE) for fork provenance.

## Acknowledgments

The upstream community — especially the authors of upstream issues #114,
#128, #134, #152, #154, #158 — identified every gap fixed here. This fork is
built on their work.

Full credit roll — all 124 upstream contributors — is in
[ACKNOWLEDGMENTS.md](ACKNOWLEDGMENTS.md). Every PR and issue author is
dispositioned in the triage matrix and welcome to shepherd their fix here.

<!-- PORTAL:START (auto portal links, do not remove) -->

---

<p align="center">
  🌐 <a href="https://www.huodouai.com">火斗云智AIOS · 官网</a> ｜
  🧩 <a href="https://www.modelscope.cn/profile/zongyuanroot">魔搭 · ModelScope</a> ｜
  🧭 <a href="https://github.com/tanbopiao#从这里开始--start-here">更多作品 · 门面导航</a>
</p>

<p align="center"><sub>Portal links auto-appended · 只增不覆盖 · Powered by 火斗云智AIOS</sub></p>
<!-- PORTAL:END -->


## Contact / 联系

- Email: [195162494@qq.com](mailto:195162494@qq.com)
- Website / 官网: [huodouai.com](https://www.huodouai.com)


## FAQ

**What is xuanjian?**
xuanjian is a maintained hard fork of [security-audit-skill](cloudflare/security-audit-skill) maintained by the tanbopiao preservation network, kept aligned with the network's curation standard and actively maintained.

**How does this relate to the upstream project?**
All credit for the original project belongs to the upstream authors. This repository preserves their work with attribution and license intact, and adds ongoing maintenance on top; it is not affiliated with or endorsed by the upstream project.

**Who maintains this repository?**
The [tanbopiao preservation network](https://github.com/tanbopiao) — maintainer site: [huodouai.com](https://huodouai.com).

**What license does it use?**
The upstream license is preserved as-is (see LICENSE).

## Agent 一键接入

```bash
# 安装与使用见 README 快速开始节
```

- 自装手册：[docs/agent-setup.md](docs/agent-setup.md)
- 技能卡：[SKILL.md](SKILL.md)

# Contributing to 玄鉴 XuanJian

Thanks for helping. This fork exists because the upstream project accumulated
65+ unmerged PRs — we intend to review everything, quickly.

## Ground rules

1. **Every PR gets a response within 7 days** — even if the answer is "not
   now, here's why". Silence is the failure mode this fork was created to fix.
2. **Run the gates before opening a PR**: `node --test tests/` must pass.
3. **One PR, one concern.** Parallel PRs touching the same validator will be
   reviewed together and the best implementation merged; the rest get a clear
   explanation, not silence.
4. **Evidence discipline applies to us too**: changes to validators must ship
   with tests that fail before the change and pass after it.

## What we will not merge

- Changes that weaken the fail-closed gates (byte anchoring, artifact
  existence, sandbox declaration) without a replacement of equal or greater
  strength.
- Formatting-only churn on files with pending functional PRs.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md).

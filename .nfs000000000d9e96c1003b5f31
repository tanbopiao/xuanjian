# Security Policy

## Supported versions

This is a young fork; only the latest commit on `main` is supported.

## Reporting a vulnerability

Open a private security advisory via GitHub's "Report a vulnerability" button,
or contact the maintainers directly. Do not open a public issue for an
unpatched vulnerability.

## Scope

玄鉴 is an audit methodology and set of validators. Vulnerabilities in scope:
validator bypasses (a finding that should fail a gate but passes), path
traversal or symlink attacks in artifact promotion/validation, and any way to
reach `confirmed` without passing the three gates.

Out of scope: vulnerabilities in audited targets (report those to the target's
owners), and theoretical issues without a demonstrated bypass.

## The incident that shaped this policy

Upstream issue #128 documented a real incident where an agent wiped a user's
home directory because sandbox constraints existed only as prose. 玄鉴's
answer is `check-sandbox.cjs`: fail-closed, machine-checked, no exceptions.

# Contributing to secaudit

Contributions to `secaudit` are welcome, provided every pull request keeps the codebase legally clean for dual-licensing (`AGPL-3.0-only` + commercial licenses).

## 1. Contributor License Agreement (CLA)

Before any pull request can be merged, you must accept [`CLA.md`](CLA.md). Comment on your pull request:

```text
I have read the CLA Document and I hereby sign the CLA.
```

Pull requests without a signed CLA cannot be merged.

## 2. License Hygiene & Semgrep Rules

- All new files must include the header:
  `SPDX-License-Identifier: AGPL-3.0-only`
- Do **not** copy text verbatim from OWASP ASVS, OWASP Top 10, or CIS Benchmarks into checklists or code. Write findings and checklist items in your own words and reference rule IDs only (for example, `V1.2`, `API2`, `LLM01`).
- Do **not** embed or bundle Semgrep Registry rules (`p/...`, licensed under Semgrep Rules License v1.0) into this repository or into any commercial/hosted scanning layer.

## 3. Local Verification Before Opening a PR

1. Keep bash scripts portable across macOS and Linux (avoid GNU-only flags; use `sed -i.bak` and `readlink -f`).
2. Never relax `--restricted`, `--tools Read,Grep,Glob`, `--permission-mode dontAsk`, or secret stripping on `$SRC`.
3. Run the scanner self-check locally and make sure no secrets or personal hostnames are introduced:

```bash
./secaudit.sh . --no-ai
```

If you modified `review.md`, `server/review.md`, or the Claude invocation flags, also verify `tests/restricted.sh` and a bounded review run (`--budget 3`).

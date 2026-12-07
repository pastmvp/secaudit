# secaudit

**A one-command security audit for AI-built and production codebases: proven open-source scanners plus a read-only Claude Code review.**

`secaudit` checks for leaked secrets and private server addresses (in the working tree and across the full git history), vulnerable transitive dependencies, dangerous code patterns, and flaws in auth, webhooks, containers, and deployment. Your project's code is never modified.

```bash
secaudit ~/code/my-app              # scanners + Claude review, report saved automatically
secaudit ~/code/my-app --no-ai      # scanners only, ~30 seconds
secaudit ~/code/my-app --budget 40 --model opus
```

Live servers work the same way via SSH alias:

```bash
secaudit --server my-vps            # read-only SSH snapshot + external port check + Claude review
```

Or inside a Claude Code session: `/secaudit ~/code/my-app`. Scanners run locally without spawning a nested API step, and the active session performs the review so you can inspect findings and plan fixes immediately.

> **Current review prompt language:** The included [`review.md`](review.md) and [`server/review.md`](server/review.md) checklists and CLI status messages are currently written in Russian. To generate English reports out of the box, add `"Write the final report in English."` at the top of `review.md` (or translate the checklist file) — the scanner and isolation pipeline is language-neutral.

---

## Need a 48-Hour Human Audit Instead of DIY?

Maintained by **[PastMVP](https://pastmvp.help)** — we run **48-hour Vibe-Code Security Checkups ($299)** and **Full Production Rescues ($1,500–$3,500)** for Cursor, Lovable, Bolt, Replit, and Claude Code apps before Stripe payments and real users hit production.

- Automated scanner pass + manual line-by-line review of auth, RLS, IDOR, Stripe webhooks, and live VPS exposure
- Prioritized fix prompts and patch diffs
- Contact: `audit@pastmvp.help` · [https://pastmvp.help](https://pastmvp.help)

---

## What It Checks

| Step | Tool | What It Looks For |
|---|---|---|
| Secrets in history | `gitleaks git` | API keys and tokens across every commit (for a monorepo subfolder, only that subfolder's history) |
| Secrets in files | `gitleaks dir` | Secrets in working files that could enter git |
| Repo hygiene | `hygiene.py` | Tracked or historical `.env` files, keys, and databases; private server names and IPs (`~/.ssh/config` + custom lists) in tree and history; `.gitignore` coverage; public GitHub remote check |
| Code patterns | `semgrep` (`security-audit`, `secrets`, `owasp-top-ten`, Python/JS/TS/PHP, Dockerfile, compose, GitHub Actions), `bandit` | Injections, dangerous calls, weak crypto, root containers |
| Dependencies | `uv pip compile` -> `osv-scanner` | Known CVEs across the resolved Python dependency tree (matched to the Python version in your `Dockerfile`) and in npm, Go, Composer, Cargo, and other lockfiles |
| Images & IaC | `trivy` (optional) | Known CVEs in base images from `Dockerfile` and compose files (pulled from registry, no Docker daemon required); Dockerfile, Kubernetes, Terraform, and Helm misconfigurations |
| Manual-style AI review | `claude -p` using [`review.md`](review.md) | Entry-point map; confirmation or dismissal of every scanner hit against real code; checklist audit across the blocks below |

The review checklist covers a core block for every codebase plus targeted modules:

- **Always:** authorization and tenant isolation (IDOR), race conditions and skipped workflow steps, mass assignment, secret leakage (containers and frontend bundles), personal data and backups, injections (SQL, shell, templates, HTML, XXE, ReDoS), SSRF, archive/file handling, cryptography, error handling, DoS, config hygiene, dependency substitution, and git history.
- **Web UI:** cookies and sessions, CSRF, auth and password reset, security headers, CORS, open redirects.
- **API:** JWT, OAuth/OIDC, webhook signature verification and replay, unvalidated upstream API responses, forgotten routes.
- **Telegram bots:** user ID authorization, group chat callbacks, webhook `secret_token`, unauthorized groups, broadcast abuse.
- **Docker:** container user, capabilities, `docker.sock`, resource limits, pinned images, ufw-bypassing published ports, inter-container reachability.
- **CI/CD:** `pull_request_target`, `run:` script injections, pinned actions, `GITHUB_TOKEN` permissions.
- **Server configs:** nginx/Caddy, systemd, cron and backups, WordPress, Cloudflare Workers.
- **LLMs & agents:** data exfiltration to prompts, prompt injection, unsanitized model output, unconfirmed tool execution, secrets in system prompts, RAG boundaries, spend caps.

Checklist items reference OWASP ASVS 5.0, OWASP API Security Top 10 2023, and OWASP Top 10 for LLM 2025 IDs in original wording (no standard text is copied).

Each run compares findings against the previous report: new, still open, fixed.

---

## Live Server Audit

`secaudit --server <ssh-alias>` audits a live VPS over a single read-only SSH connection. [`server/collect.sh`](server/collect.sh) installs nothing, restarts nothing, and never runs `apt update`. It collects:

- OS, running vs. installed kernel (pending reboot), security updates, unattended-upgrades, livepatch
- Listening ports and processes, ufw, nftables, iptables, `DOCKER-USER`, fail2ban
- `sshd` settings, `authorized_keys` (fingerprints only), users, `sudo`, recent logins
- systemd services, timers, cron, Docker containers (`--privileged`, root, host network, `docker.sock`), rootless Docker
- nginx, Apache, Caddy, TLS certificates, WordPress, exposed `.git` / `.env` / dumps in web roots
- World-readable secrets and SQLite databases (checking parent directory permissions and `-wal` / `-shm` journals)
- `sysctl`, AppArmor, time sync, proxy panels, backup indicators

Your local machine then checks which listening ports are reachable from outside, and Claude reviews the snapshot against [`server/review.md`](server/review.md). Raw passwords and private keys are never included, though hostnames, firewall rules, and usernames are sent to the model. Reports are saved to `~/.local/share/secaudit/servers/<alias>/<date_time>/` (override with `SECAUDIT_SERVERS_DIR`, default review budget `$10`).

---

## Output Layout

```text
<project>/docs/memory/secaudit/2026-12-06_1200/
├── REPORT.md      # summary, findings table, remediation details, entry-point map
├── summary.md     # scanner summary
├── run.log        # run log and tool versions
└── raw/           # raw JSON output from every scanner
```

Reports list your vulnerabilities — keep them out of git globally:

```bash
echo '**/docs/memory/' >> "$(git config --global core.excludesFile || echo ~/.config/git/ignore)"
```

---

## Run Isolation & Safety Guarantees

- **Temporary scrubbed copy:** Scanners and `claude -p` run on a temporary copy excluding git-ignored files, dangerous filenames (`.env*`, databases, keys, `.npmrc`, `*.tfstate`), files where `gitleaks` detected secrets, and symlinks — preventing local secrets from reaching an external LLM. `summary.md` logs how many files were hidden.
- **Restricted Claude execution:** Runs with `--restricted` (no shell, no network, filesystem restricted to the scrubbed copy and run folder), `--tools Read,Grep,Glob`, `--permission-mode dontAsk`, no MCP servers, and `--max-budget-usd`.
- **Anti-suppression:** Project-level scanner configs (`.gitleaks.toml`, `.semgrepignore`, `.bandit`, `osv-scanner.toml`, `.trivyignore`) and inline ignores (`# nosec`, `nosemgrep`, `gitleaks:allow`) are stripped/bypassed during scanning and logged for review.
- **Safe Python resolution:** `uv pip compile --no-config --no-build` uses PyPI explicitly and reads wheel metadata only, avoiding third-party `setup.py` execution or custom index hijacking.
- **Private report permissions:** `umask 077` restricts output folders to your user.
- **Boundary self-test:** Run [`tests/restricted.sh`](tests/restricted.sh) on your machine to verify the `--restricted` file boundary.
- **Prompt injection defense:** Audited files are treated strictly as untrusted data; comments addressed "to the auditor" are flagged as findings.

---

## Installation

Requirements: macOS or Linux, `bash`, Python 3, `git`, `jq`, and [Claude Code](https://docs.claude.com/en/docs/claude-code) (optional if using `--no-ai`).

```bash
git clone https://github.com/pastmvp/secaudit.git ~/secaudit
uv tool install semgrep && uv tool install bandit
brew install gitleaks osv-scanner jq          # or your OS package manager
brew install trivy                            # optional: container images (~1.5 GB DB in ~/.cache/trivy)
ln -s ~/secaudit/secaudit.sh ~/.local/bin/secaudit
ln -s ~/secaudit ~/.claude/skills/secaudit    # enables /secaudit in Claude Code
```

Tested with `gitleaks` 8.30, `semgrep` 1.181, `bandit` 1.9, `osv-scanner` 2.7, `uv` 0.11–0.13, `trivy` 0.76, and Claude Code 2.1. Without `trivy`, the image step is skipped and marked as not installed in `summary.md`.

---

## Configuration

Store private server hostnames/IPs that should never leak into repositories in `~/.config/secaudit/config.sh`:

```bash
SECAUDIT_HOSTS="my-vps db.internal.example"        # space-separated hostnames
SECAUDIT_HOST_FILES="$HOME/notes/servers.md"       # colon-separated files to extract IPs from
```

`Host` and `HostName` entries from `~/.ssh/config` are always checked automatically. Matches are masked to their leading characters in reports.

---

## Cost

Scanners are free and finish in roughly 30 seconds. The optional Claude review depends on repository size (~$0.50 for a small CLI tool, a few dollars for a ~60-file app; default cap `--budget 25`). With an API key, `claude -p` bills at API rates; with a Claude subscription, it draws from plan usage limits.

---

## License & Commercial Use

- **Open-Source License:** [`AGPL-3.0-only`](LICENSE). You may use, inspect, modify, and redistribute it; any modified version or network service built on it must release its source code under `AGPL-3.0-only`.
- **Dual Licensing & Contributions:** PastMVP reserves the right to offer `secaudit` under commercial terms (including agency licenses starting at `$490/yr`). Outside pull requests require a signed [`CLA.md`](CLA.md) — see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- **Semgrep Registry Notice:** Semgrep Registry rules (`p/...`) are governed by the [Semgrep Rules License v1.0](https://semgrep.dev/legal/rules-license/): permitted for internal business use, **not** for redistribution or offering as a hosted scanning service to third parties. `secaudit` bundles no `p/...` rules; `semgrep` fetches them locally on your machine. Any hosted or commercial service must replace `p/...` with custom or permissively licensed rules.

---

## Limitations

- Repository mode inspects source code and IaC only; live firewall, file permissions, and open ports require `--server <alias>` (which checks TCP reachability from your machine, not external UDP).
- Built container images as a whole are not scanned (base images are checked via `trivy`; project packages via `osv-scanner`). Run `trivy image <image>` in your build pipeline.
- Because `osv-scanner` resolves `requirements.txt` differently from `pip`, Python manifests are hidden from `osv-scanner` and the `uv`-resolved tree is scanned instead.

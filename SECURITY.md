# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `secaudit` — especially a bypass of the `--restricted` sandbox, secret-stripping logic, or read-only `--server` collection — please report it privately rather than opening a public GitHub issue.

- **Contact:** `audit@pastmvp.help`
- **Subject line:** `[SECURITY] secaudit: <short summary>`
- **What to include:**
  - Steps to reproduce or a minimal proof of concept
  - Affected script/file and tool versions (`gitleaks`, `semgrep`, `osv-scanner`, `claude`)
  - Potential impact on local secret isolation or remote server safety

We aim to acknowledge reports within 48 hours and coordinate a fix before public disclosure.

## Scope Notes

- `secaudit` executes local security scanners on a temporary copy of your repository and runs `claude -p` in read-only `--restricted` mode.
- Never commit real API keys, `.env` files, SSH keys, or server host lists into issues or pull requests.

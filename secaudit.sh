#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 mobileaddict
# Security audit for your own projects: scanners + read-only Claude Code review.
#
#   secaudit.sh <project_dir> [--no-ai] [--budget 25] [--model opus]
#
# Report is written to <project>/docs/memory/secaudit/<date_time>/REPORT.md (keep that folder out of git — see README),
# raw scanner outputs go to raw/ inside the same folder. See README.md for workflow, config, and coverage.
# Body wrapped in { ... exit; }: bash reads the script incrementally, so edits during a run will not break it.
{
set -u
umask 077  # reports and raw outputs list weaknesses: owner-readable only
# Follow symlinks via readlink: the script is typically invoked via ~/.local/bin, with hygiene.py and review.md beside it
DIR=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
CONF="${XDG_CONFIG_HOME:-$HOME/.config}/secaudit/config.sh"  # private SECAUDIT_HOSTS / SECAUDIT_HOST_FILES
[ -f "$CONF" ] && . "$CONF" && export SECAUDIT_HOSTS SECAUDIT_HOST_FILES
# Live server mode: secaudit --server <ssh-alias>
[ "${1:-}" = --server ] && { shift; exec bash "$DIR/server/server.sh" "$@"; }
[ $# -ge 1 ] && [ -d "$1" ] || { echo "usage: $0 <project_dir> [--no-ai] [--budget USD] [--model M]
       $0 --server <ssh-alias> [--no-ai] [--budget USD] [--model M]" >&2; exit 2; }
PROJ=$(cd "$1" && pwd); shift
AI=1; BUDGET=25; MODEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-ai) AI=0 ;;
    --budget) BUDGET="$2"; shift ;;
    --model) MODEL="$2"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
export PATH="$HOME/.local/bin:/opt/homebrew/bin:$PATH"
for t in gitleaks semgrep bandit osv-scanner uv jq; do
  command -v $t >/dev/null || { echo "missing $t — see $DIR/README.md, Installation" >&2; exit 1; }
done
TRIVY=$(command -v trivy)  # optional: without it, the image step is reported as "not installed"

STAMP=$(date +%Y-%m-%d_%H%M)
OUT="$PROJ/docs/memory/secaudit/$STAMP"
RAW="$OUT/raw"
mkdir -p "$RAW" || exit 1
PREV=$(ls -d "$PROJ"/docs/memory/secaudit/*/REPORT.md 2>/dev/null | grep -v "/$STAMP/" | tail -1)
LOG="$OUT/run.log"
step() { echo "== $*" | tee -a "$LOG"; }
{ gitleaks version; semgrep --version; bandit --version | head -1; osv-scanner --version | head -1; uv --version
  [ -n "$TRIVY" ] && trivy --version | head -1; } >>"$LOG" 2>&1

# Project may be a subdirectory of a monorepo: detect repo root and prefix via git
TOP=$(git -C "$PROJ" rev-parse --show-toplevel 2>/dev/null)
REL=$(git -C "$PROJ" rev-parse --show-prefix 2>/dev/null)

# Temporary copy without git-ignored files (.env, data, .venv): scanners and Claude see only what could
# enter git, so local secrets and user data never reach an external model
WORK=$(mktemp -d "${TMPDIR:-/tmp}/secaudit.XXXXXX") || exit 1
[ -n "$WORK" ] && [ -d "$WORK" ] || exit 1
trap 'rm -rf "$WORK"' EXIT
SRC="$WORK/src"
mkdir "$SRC" "$WORK/hidden" || exit 1
if [ -n "$TOP" ]; then
  (cd "$PROJ" && git ls-files -co --exclude-standard -z \
    | while IFS= read -r -d '' f; do [ -f "$f" ] && printf '%s\0' "$f"; done \
    | tar --null -T - -cf -) | tar -xf - -C "$SRC"
else
  rsync -a --exclude .git --exclude '.env*' --exclude .venv --exclude venv --exclude node_modules \
    --exclude data --exclude docs/memory --exclude '*.db' --exclude '*.sqlite*' --exclude '*.pem' \
    --exclude '*.key' "$PROJ/" "$SRC/"
fi
cd "$SRC" || exit 1
[ -n "$(ls -A "$SRC")" ] || { echo "!! temporary project copy is empty — see $LOG" | tee -a "$LOG" >&2; exit 1; }

# Prevent the project from silencing scanners: remove local scanner configs (backup saved in raw/scanner-configs/),
# enforce explicit tool configs, and bypass inline suppressions (# nosec, nosemgrep, gitleaks:allow)
SCONF=""
while IFS= read -r -d '' f; do
  f=${f#./}; SCONF="$SCONF $f"
  mkdir -p "$RAW/scanner-configs/$(dirname "$f")" && mv "$f" "$RAW/scanner-configs/$f"
done < <(find . \( -name .gitleaks.toml -o -name .gitleaksignore -o -name .semgrepignore -o -name .bandit \
  -o -name osv-scanner.toml -o -name .trivyignore -o -name .trivyignore.yaml -o -name trivy.yaml \) -type f -print0)
nsup() { grep -rIE "$1" . 2>/dev/null | wc -l | tr -d ' '; }
NOSUP="# nosec — $(nsup '#[[:space:]]*nosec'), nosemgrep — $(nsup nosemgrep), gitleaks:allow — $(nsup 'gitleaks:allow')"
printf '[extend]\nuseDefault = true\n' >"$WORK/gitleaks.toml"
mkdir "$WORK/noignore" && : >"$WORK/osv-scanner.toml"
GL=(--config "$WORK/gitleaks.toml" --gitleaks-ignore-path "$WORK/noignore" --ignore-gitleaks-allow)

step "secrets: git history"
if [ -n "$TOP" ]; then
  # --log-opts replaces gitleaks git log defaults completely: restore --all and --full-history explicitly
  gitleaks git "$TOP" ${REL:+"--log-opts=--all --full-history -- $REL"} "${GL[@]}" --redact --no-banner --log-level error --exit-code 0 \
    --report-format json --report-path "$RAW/gitleaks-history.json" >>"$LOG" 2>&1
fi
step "secrets: working tree (excluding git-ignored)"
gitleaks dir . "${GL[@]}" --redact --no-banner --log-level error --exit-code 0 \
  --report-format json --report-path "$RAW/gitleaks-tree.json" >>"$LOG" 2>&1

step "hygiene: dangerous files, private hosts/IPs, .gitignore, remote visibility"
python3 "$DIR/hygiene.py" "$PROJ" "$RAW/hygiene.json" >>"$LOG" 2>&1

step "semgrep"
semgrep scan --metrics=off --quiet --disable-version-check --disable-nosem --json --output "$RAW/semgrep.json" \
  --config p/security-audit --config p/secrets --config p/owasp-top-ten \
  --config p/python --config p/javascript --config p/typescript --config p/php \
  --config p/dockerfile --config p/docker-compose --config p/github-actions . >>"$LOG" 2>&1

PYFILES=$(find . -name '*.py' -not -path './tests/*' | head -1)
if [ -n "$PYFILES" ]; then
  step "bandit"
  bandit -r . -x ./tests,./test --ignore-nosec -f json -o "$RAW/bandit.json" -q >>"$LOG" 2>&1
fi

step "dependencies: osv-scanner (all ecosystem lockfiles + full Python tree via uv)"
# requirements*.txt usually omit transitive dependencies — resolve them via uv for the Dockerfile Python version
PYV=$(grep -hoE '^FROM python:([0-9]+\.[0-9]+)' Dockerfile* 2>/dev/null | head -1 | cut -d: -f2)
PYV=${PYV:-3.12}
for req in requirements*.txt pyproject.toml; do
  [ -f "$req" ] || continue
  d="$RAW/pylock/$req"; mkdir -p "$d"
  if [ "$req" = pyproject.toml ] && [ -f uv.lock ]; then
    uv export --no-config --frozen --no-hashes -q -o "$d/requirements.txt" >>"$LOG" 2>&1
  else
    # --no-build: wheel metadata only, never execute third-party setup.py locally;
    # --no-config and explicit PyPI: ignore custom index settings inside the audited project
    uv pip compile "$req" --no-config --default-index https://pypi.org/simple --python-version "$PYV" --no-build --no-header -q -o "$d/requirements.txt" >>"$LOG" 2>&1
  fi && continue
  # Resolution failed (commonly source-only packages since --no-build will not compile them): mark unchecked
  echo "!! $req failed to resolve via uv — its dependencies were NOT audited (see run.log; usually a source-only package)" | tee -a "$LOG"
done
# osv-scanner resolves Python manifests differently from pip, so hide them temporarily and scan uv-resolved trees instead
for f in requirements*.txt pyproject.toml uv.lock; do [ -f "$f" ] && mv "$f" "$WORK/hidden/"; done
OSV_PATHS=(.); [ -d "$RAW/pylock" ] && OSV_PATHS+=("$RAW/pylock")
osv-scanner scan source -r --allow-no-lockfiles --config "$WORK/osv-scanner.toml" "${OSV_PATHS[@]}" --format json \
  --output-file "$RAW/osv.json" >>"$LOG" 2>&1
for f in "$WORK"/hidden/*; do [ -e "$f" ] && mv "$f" .; done
[ -f "$RAW/osv.json" ] && sed -i.bak "s|$SRC/|./|g; s|$RAW/pylock/|pylock/|g" "$RAW/osv.json" && rm -f "$RAW/osv.json.bak"

if [ -n "$TRIVY" ]; then
  step "trivy: base images (Dockerfile, compose) and deployment configs"
  # Images are pulled from registries without Docker daemon. Keep temp files in cache (~1.5 GB DB; /tmp can be small)
  TT="${XDG_CACHE_HOME:-$HOME/.cache}/secaudit/trivy-tmp"; mkdir -p "$TT" "$RAW/trivy"
  TR=(--quiet --skip-version-check --config "" --ignorefile "" --format json)
  python3 "$DIR/hygiene.py" --images . >"$WORK/images.txt"
  head -10 "$WORK/images.txt" >"$RAW/trivy/images.txt"
  [ "$(wc -l <"$WORK/images.txt")" -gt 10 ] && echo "!! trivy: more than 10 images found, scanned the first 10" | tee -a "$LOG"
  while IFS= read -r img; do
    f="$RAW/trivy/$(printf '%s' "$img" | tr -c 'A-Za-z0-9._-' '_').json"
    TMPDIR="$TT" trivy image "${TR[@]}" --scanners vuln --ignore-unfixed --severity HIGH,CRITICAL \
      --output "$f" "$img" </dev/null >>"$LOG" 2>&1 \
      || { rm -f "$f"; echo "!! trivy: failed to pull image $img (custom/private registry or offline) — see run.log" | tee -a "$LOG"; }
  done <"$RAW/trivy/images.txt"
  TMPDIR="$TT" trivy config "${TR[@]}" --output "$RAW/trivy-config.json" . </dev/null >>"$LOG" 2>&1
fi

# Summary: one row per step so a skipped or failed step never looks like "0 findings"
{
  echo "# Scanner Summary — $(basename "$PROJ"), $STAMP"
  echo
  echo "| Scanner | Findings | File |"
  echo "|---|---:|---|"
  cnt() {
    if [ -f "$RAW/$2" ]; then echo "| $1 | $(jq -r "$3" "$RAW/$2" 2>/dev/null || echo 'parse error') | raw/$2 |"
    else echo "| $1 | **not run** | $4 |"; fi
  }
  cnt "gitleaks, git history" gitleaks-history.json 'length' "$([ -n "$TOP" ] && echo 'failed — see run.log' || echo 'not a git repository')"
  cnt "gitleaks, working tree" gitleaks-tree.json 'length' "failed — see run.log"
  cnt "hygiene" hygiene.json 'if .note then "**skipped:** " + .note else [.danger_files, .danger_in_history, .infra_ids, .tailnet_ips, .infra_in_history, .gitignore] | map(length) | add end' "failed — see run.log"
  cnt "semgrep" semgrep.json '.results | length' "failed — see run.log"
  cnt "bandit" bandit.json '.results | length' "$([ -n "$PYFILES" ] && echo 'failed — see run.log' || echo 'no .py files')"
  # Empty results happen both when clean and when no manifests exist — only report "no manifests" if 0 packages were found
  OSV_PKGS=$(grep -oE 'found [0-9]+ packages' "$LOG" | awk '{s+=$2} END {print s+0}')
  OSVROW=$(cnt "osv-scanner, dependencies" osv.json "if (.results | length) == 0 then (if $OSV_PKGS > 0 then \"0 (packages: $OSV_PKGS)\" else \"no manifests\" end) else [.results[]?.packages[]?.vulnerabilities[]?] | length end" "failed — see run.log")
  # If Python tree failed to resolve, never present dependency scanning as clean
  if grep -q "failed to resolve via uv" "$LOG"; then
    [ "$OSV_PKGS" -gt 0 ] && OSVROW=$(printf '%s' "$OSVROW" | sed 's/ | raw\/osv.json |$/ (**partial** — see below) | raw\/osv.json |/') \
      || OSVROW="| osv-scanner, dependencies | **unchecked** — Python dependency tree failed to resolve, see below | raw/osv.json |"
  fi
  echo "$OSVROW"
  if [ -z "$TRIVY" ]; then echo "| trivy, base images | not installed (optional) | — |"
  elif [ ! -s "$RAW/trivy/images.txt" ]; then echo "| trivy, base images | no registry images found | — |"
  else
    TV=$(cat "$RAW"/trivy/*.json 2>/dev/null | jq -s '[.[].Results[]?.Vulnerabilities[]?] | length')
    echo "| trivy, base images: $(wc -l <"$RAW/trivy/images.txt" | tr -d ' ') (fixable HIGH/CRITICAL) | ${TV:-parse error} | raw/trivy/ |"
  fi
  [ -n "$TRIVY" ] && cnt "trivy, deployment configs" trivy-config.json '[.Results[]?.Misconfigurations[]?] | length' "failed — see run.log"
  grep -q '^!! ' "$LOG" && echo && grep '^!! ' "$LOG"
  echo
  [ -n "$SCONF" ] && echo "Project scanner configs were ignored:$SCONF (originals saved in raw/scanner-configs/)."
  echo "Inline suppressions disabled; matches on suppressed lines are counted: $NOSUP."
  echo
  echo "Scanner errors: $(grep -ciE 'error|traceback|fatal' "$LOG") line(s) in run.log."
} >"$OUT/summary.md"
cat "$OUT/summary.md"

if [ "$AI" = 1 ]; then
  step "Claude review (budget \$$BUDGET)"
  [ -n "$PREV" ] && cp "$PREV" "$OUT/prev-REPORT.md"
  # Defense beyond .gitignore: strip secrets, DBs, and keys that .gitignore missed before invoking Claude
  # (scanners already saw them via hygiene and gitleaks), and delete symlinks that could escape the temp copy.
  find "$SRC" -type l -delete
  { python3 "$DIR/hygiene.py" --danger "$SRC"
    [ -f "$RAW/gitleaks-tree.json" ] && jq -j '[.[].File] | unique | .[] | . + "\u0000"' "$RAW/gitleaks-tree.json"
  } | while IFS= read -r -d '' f; do
    [ -f "$SRC/$f" ] && rm -f "$SRC/$f" && echo "hidden from model: $f"
  done | tee -a "$LOG"
  HIDDEN=$(grep -c '^hidden from model: ' "$LOG")
  [ "$HIDDEN" -gt 0 ] && echo "Hidden from model: $HIDDEN file(s) with secrets or dangerous filenames — list in run.log." >>"$OUT/summary.md"
  PROMPT="The current working directory is a temporary copy of $PROJ excluding git-ignored files (.env, data, .venv).
In the report, write paths relative to the project root. Raw scanner outputs: $RAW, summary: $OUT/summary.md.
Previous report: $([ -n "$PREV" ] && echo "$OUT/prev-REPORT.md" || echo none).
Perform the security audit according to the instructions below. In your final message, output only the full Markdown report,
with no preamble and no commentary about what you did — it is saved directly to disk as-is.

$(cat "$DIR/review.md")"
  # Read-only execution: --restricted disables shell commands and network, skips project settings, and confines
  # file tools to the copy and run folder; dontAsk rejects anything not explicitly allowed.
  claude -p --restricted --strict-mcp-config --tools Read,Grep,Glob --permission-mode dontAsk \
    --add-dir "$OUT" --no-session-persistence --max-budget-usd "$BUDGET" ${MODEL:+--model "$MODEL"} \
    --output-format json "$PROMPT" >"$RAW/claude.json" 2>>"$LOG"
  # Only promote to REPORT.md on success so a failed run never becomes prev-REPORT.md on the next run
  jq -r '.result // empty' "$RAW/claude.json" >"$RAW/report-draft.md"
  COST=$(jq -r '.total_cost_usd // "?"' "$RAW/claude.json")
  if [ -s "$RAW/report-draft.md" ] && [ "$(jq -r '.is_error' "$RAW/claude.json")" = false ]; then
    mv "$RAW/report-draft.md" "$OUT/REPORT.md"
    echo "Report: $OUT/REPORT.md (review cost \$$COST)"
  else
    echo "!! review failed (cost \$$COST): see $RAW/claude.json and $LOG" >&2
    exit 1
  fi
else
  echo "Review skipped (--no-ai): summary $OUT/summary.md, raw outputs $RAW. Run inside Claude Code with /secaudit $PROJ"
fi
exit
}

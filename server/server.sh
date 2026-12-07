#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 mobileaddict
# Live server audit: read-only SSH snapshot + external TCP port probe + Claude review.
#
#   secaudit --server <ssh-alias> [--no-ai] [--budget 10] [--model opus]
#
# Report is written to ${SECAUDIT_SERVERS_DIR:-~/.local/share/secaudit/servers}/<alias>/<date_time>/REPORT.md.
{
set -u
umask 077
DIR=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
USAGE="usage: secaudit --server <ssh-alias> [--no-ai] [--budget USD] [--model M]"
[ $# -ge 1 ] && [ "${1#-}" = "$1" ] || { echo "$USAGE" >&2; exit 2; }
HOST=$1; shift
AI=1; BUDGET=10; MODEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-ai) AI=0 ;;
    --budget) BUDGET="$2"; shift ;;
    --model) MODEL="$2"; shift ;;
    *) echo "unknown option: $1" >&2; echo "$USAGE" >&2; exit 2 ;;
  esac
  shift
done
export PATH="$HOME/.local/bin:/opt/homebrew/bin:$PATH"
for t in ssh jq python3; do command -v $t >/dev/null || { echo "missing $t" >&2; exit 1; }; done

STAMP=$(date +%Y-%m-%d_%H%M)
BASE="${SECAUDIT_SERVERS_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/secaudit/servers}"
SAFE=$(printf '%s' "$HOST" | tr -c 'A-Za-z0-9._-' '_')
OUT="$BASE/$SAFE/$STAMP"
RAW="$OUT/raw"
mkdir -p "$RAW" || exit 1
PREV=$(ls -d "$BASE/$SAFE"/*/REPORT.md 2>/dev/null | grep -v "/$STAMP/" | tail -1)
LOG="$OUT/run.log"
step() { echo "== $*" | tee -a "$LOG"; }
sect() { sed -n "/^=== $1\$/,/^=== /p" "$RAW/collect.txt" | sed '1d;$d'; }

step "collecting host state over ssh (read-only, single connection)"
ssh -o BatchMode=yes -o ConnectTimeout=15 "$HOST" 'bash -s' <"$DIR/server/collect.sh" >"$RAW/collect.txt" 2>>"$LOG"
RC=$?
grep -q '^=== done$' "$RAW/collect.txt" \
  || echo "!! collection did not finish cleanly (ssh exited $RC) — see run.log; some sections may be empty" | tee -a "$LOG"

step "external port probe: connecting from this machine"
ADDR=$(ssh -G "$HOST" 2>/dev/null | awk '/^hostname /{print $2; exit}')
# TCP ports listening beyond localhost (including published Docker ports)
sect listen | awk '$1=="tcp"{print $5}' | grep -vE '^(127\.|\[::1\]|::1:|\[::ffff:127\.)' \
  | sed -E 's/.*://' | sort -un >"$RAW/listen-ports.txt"
python3 -I - "$ADDR" "$RAW/listen-ports.txt" >"$RAW/ports.txt" 2>>"$LOG" <<'EOF'
import socket, sys
addr, ports = sys.argv[1], [p.strip() for p in open(sys.argv[2]) if p.strip().isdigit()]
for p in ports:
    s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET)
    s.settimeout(4)
    try:
        s.connect((addr, int(p)))
        print(p, "open")
    except OSError:
        print(p, "closed")
    finally:
        s.close()
EOF

{
  echo "# Server Summary — $HOST, $STAMP"
  echo
  echo "| Check | Result |"
  echo "|---|---|"
  echo "| Collection | $(grep -q '^=== done$' "$RAW/collect.txt" && echo 'complete' || echo '**incomplete** — see run.log') ($(sect whoami | head -1 | grep -q 'uid=0(' && echo 'root' || sect whoami | head -1 | grep -o 'sudo_nopass=[a-z]*' || echo 'no data')) |"
  echo "| OS | $(sect host | sed -n 's/.*Operating System: //p' | head -1) |"
  RUN=$(sect kernels | sed -n 's/^running=//p'); NEW=$(sect kernels | sed -n 's/^newest=//p')
  echo "| Kernel | running $RUN$([ -n "$NEW" ] && [ "$NEW" != "$RUN" ] && echo ", **newer installed: $NEW**")$([ "$(sect reboot_required | head -1)" = YES ] && echo ', **reboot required**') |"
  echo "| Security updates | $(sect updates | sed -n 's/^upgradable_security=//p') (total upgradable: $(sect updates | sed -n 's/^upgradable_total=//p')) |"
  echo "| SSH | $(sect sshd | awk '$1~/^(port|permitrootlogin|passwordauthentication)$/{printf "%s %s; ", $1, $2}') |"
  echo "| Firewall | ufw: $(sect ufw | head -1 | sed 's/^Status: //'); INPUT policy: $(sect iptables | awk '$1=="-P" && $2=="INPUT"{print $3; exit}'); nft tables: $(sect nft_tables | awk '{printf "%s ", $NF}') |"
  echo "| fail2ban | $(sect fail2ban | sed -n 's/^active=//p') |"
  if [ -z "$ADDR" ]; then echo "| External ports | not checked: address unknown |"
  else
    echo "| External ports (probed from this machine) | open: $(awk '$2=="open"{printf "%s ", $1}' "$RAW/ports.txt")$(grep -q 'closed' "$RAW/ports.txt" && echo "; listening but closed: $(awk '$2=="closed"{printf "%s ", $1}' "$RAW/ports.txt")") |"
  fi
  echo "| Docker | containers $(sect docker | grep -c ' priv='), privileged $(sect docker | grep -c 'priv=true'), 0.0.0.0 published ports $(sect docker | grep -oE '0\.0\.0\.0:[0-9]+->' | sort -u | wc -l | tr -d ' ')$(sect docker | grep -q 'rootless docker' && echo ', rootless present') |"
  echo "| World-readable secrets & DBs | $(sect secrets_readable | grep -c 'reachable=yes') reachable by path, $(sect secrets_readable | grep -c 'reachable=no') blocked by parent dir |"
  echo "| Failed systemd units | $(sect failed_units | grep -c .) |"
  echo "| SSH logins (24h) | $(sect ssh_auth_24h | head -1) |"
  echo
  case "$ADDR" in 100.*|fd7a:*) echo "Server address is in a tailnet: external port reachability is not public internet exposure.";; esac
  echo "Ports were probed from the machine running secaudit: if its IP is allowlisted, outsiders may see less."
  echo "External UDP ports are not probed."
  grep -q '^!! ' "$LOG" && echo && grep '^!! ' "$LOG"
} >"$OUT/summary.md"
cat "$OUT/summary.md"

if [ "$AI" = 1 ]; then
  step "Claude review (budget \$$BUDGET)"
  [ -n "$PREV" ] && cp "$PREV" "$OUT/prev-REPORT.md"
  cd "$OUT" || exit 1
  PROMPT="The current working directory holds the snapshot for server $HOST at $STAMP: raw/collect.txt (collector output with
'=== section' headers), raw/ports.txt (external TCP probes from the auditor machine), summary.md (summary).
Previous report: $([ -n "$PREV" ] && echo prev-REPORT.md || echo none).
Perform the security audit according to the instructions below. In your final message, output only the full Markdown report,
with no preamble and no commentary about what you did — it is saved directly to disk as-is.

$(cat "$DIR/server/review.md")"
  # Identical to repo review: read-only, no shell or network, confined to run folder
  claude -p --restricted --strict-mcp-config --tools Read,Grep,Glob --permission-mode dontAsk \
    --no-session-persistence --max-budget-usd "$BUDGET" ${MODEL:+--model "$MODEL"} \
    --output-format json "$PROMPT" >"$RAW/claude.json" 2>>"$LOG"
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
  echo "Review skipped (--no-ai): summary $OUT/summary.md, snapshot $RAW/collect.txt. Review in session: /secaudit --server $HOST"
fi
exit
}

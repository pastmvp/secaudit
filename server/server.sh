#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 mobileaddict
# Проверка живого сервера: снимок по ssh (только чтение) + порты снаружи + разбор Claude.
#
#   secaudit --server <ssh-алиас> [--no-ai] [--budget 10] [--model opus]
#
# Отчёт — ${SECAUDIT_SERVERS_DIR:-~/.local/share/secaudit/servers}/<алиас>/<дата_время>/REPORT.md.
{
set -u
umask 077
DIR=$(cd "$(dirname "$(readlink -f "$0")")/.." && pwd)
USAGE="использование: secaudit --server <ssh-алиас> [--no-ai] [--budget USD] [--model M]"
[ $# -ge 1 ] && [ "${1#-}" = "$1" ] || { echo "$USAGE" >&2; exit 2; }
HOST=$1; shift
AI=1; BUDGET=10; MODEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-ai) AI=0 ;;
    --budget) BUDGET="$2"; shift ;;
    --model) MODEL="$2"; shift ;;
    *) echo "неизвестный ключ: $1" >&2; echo "$USAGE" >&2; exit 2 ;;
  esac
  shift
done
export PATH="$HOME/.local/bin:/opt/homebrew/bin:$PATH"
for t in ssh jq python3; do command -v $t >/dev/null || { echo "нет $t" >&2; exit 1; }; done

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

step "сбор состояния по ssh (только чтение, одно подключение)"
ssh -o BatchMode=yes -o ConnectTimeout=15 "$HOST" 'bash -s' <"$DIR/server/collect.sh" >"$RAW/collect.txt" 2>>"$LOG"
RC=$?
grep -q '^=== done$' "$RAW/collect.txt" \
  || echo "!! сбор не дошёл до конца (ssh вернул $RC) — см. run.log; разделы ниже могут быть пустыми" | tee -a "$LOG"

step "порты снаружи: подключение с этой машины"
ADDR=$(ssh -G "$HOST" 2>/dev/null | awk '/^hostname /{print $2; exit}')
# TCP-порты, которые слушают не только на localhost (включая опубликованные Docker)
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
        print(p, "открыт")
    except OSError:
        print(p, "закрыт")
    finally:
        s.close()
EOF

{
  echo "# Сводка — сервер $HOST, $STAMP"
  echo
  echo "| Проверка | Результат |"
  echo "|---|---|"
  echo "| Сбор | $(grep -q '^=== done$' "$RAW/collect.txt" && echo 'полный' || echo '**не дошёл до конца** — см. run.log') ($(sect whoami | head -1 | grep -q 'uid=0(' && echo 'root' || sect whoami | head -1 | grep -o 'sudo_nopass=[a-z]*' || echo 'нет данных')) |"
  echo "| Система | $(sect host | sed -n 's/.*Operating System: //p' | head -1) |"
  RUN=$(sect kernels | sed -n 's/^running=//p'); NEW=$(sect kernels | sed -n 's/^newest=//p')
  echo "| Ядро | работает $RUN$([ -n "$NEW" ] && [ "$NEW" != "$RUN" ] && echo ", **установлено новее: $NEW**")$([ "$(sect reboot_required | head -1)" = YES ] && echo ', **нужна перезагрузка**') |"
  echo "| Обновления безопасности | $(sect updates | sed -n 's/^upgradable_security=//p') (всего обновлений $(sect updates | sed -n 's/^upgradable_total=//p')) |"
  echo "| SSH | $(sect sshd | awk '$1~/^(port|permitrootlogin|passwordauthentication)$/{printf "%s %s; ", $1, $2}') |"
  echo "| Фаервол | ufw: $(sect ufw | head -1 | sed 's/^Status: //'); политика INPUT: $(sect iptables | awk '$1=="-P" && $2=="INPUT"{print $3; exit}'); таблицы nft: $(sect nft_tables | awk '{printf "%s ", $NF}') |"
  echo "| fail2ban | $(sect fail2ban | sed -n 's/^active=//p') |"
  if [ -z "$ADDR" ]; then echo "| Порты снаружи | не проверены: адрес не определён |"
  else
    echo "| Порты снаружи (проверено с этой машины) | открыты: $(awk '$2=="открыт"{printf "%s ", $1}' "$RAW/ports.txt")$(grep -q 'закрыт' "$RAW/ports.txt" && echo "; слушают, но закрыты: $(awk '$2=="закрыт"{printf "%s ", $1}' "$RAW/ports.txt")") |"
  fi
  echo "| Docker | контейнеров $(sect docker | grep -c ' priv='), privileged $(sect docker | grep -c 'priv=true'), портов на всех адресах $(sect docker | grep -oE '0\.0\.0\.0:[0-9]+->' | sort -u | wc -l | tr -d ' ')$(sect docker | grep -q 'rootless docker' && echo ', есть rootless') |"
  echo "| Секреты и базы, читаемые всеми | $(sect secrets_readable | grep -c 'reachable=yes') доступны по пути, $(sect secrets_readable | grep -c 'reachable=no') закрыты каталогом |"
  echo "| Упавшие юниты | $(sect failed_units | grep -c .) |"
  echo "| Входы по SSH за сутки | $(sect ssh_auth_24h | head -1) |"
  echo
  case "$ADDR" in 100.*|fd7a:*) echo "Адрес сервера — из tailnet: проверка портов «снаружи» не показательна.";; esac
  echo "Порты проверены с машины, где запущен secaudit: если её адрес в списке разрешённых, чужому видно меньше."
  echo "UDP-порты снаружи не проверяются."
  grep -q '^!! ' "$LOG" && echo && grep '^!! ' "$LOG"
} >"$OUT/summary.md"
cat "$OUT/summary.md"

if [ "$AI" = 1 ]; then
  step "разбор Claude (бюджет \$$BUDGET)"
  [ -n "$PREV" ] && cp "$PREV" "$OUT/prev-REPORT.md"
  cd "$OUT" || exit 1
  PROMPT="Текущий каталог — снимок сервера $HOST от $STAMP: raw/collect.txt (вывод скрипта сбора, разделы
«=== имя»), raw/ports.txt (подключение к портам с машины аудитора), summary.md (сводка).
Предыдущий отчёт: $([ -n "$PREV" ] && echo prev-REPORT.md || echo нет).
Сделай аудит по инструкции ниже. Последним сообщением выведи весь отчёт целиком в Markdown,
без вступлений и без слов о том, что ты сделал, — он сохраняется в файл как есть.

$(cat "$DIR/server/review.md")"
  # Как в разборе проекта: только чтение, без команд и сети, только папка прогона
  claude -p --restricted --strict-mcp-config --tools Read,Grep,Glob --permission-mode dontAsk \
    --no-session-persistence --max-budget-usd "$BUDGET" ${MODEL:+--model "$MODEL"} \
    --output-format json "$PROMPT" >"$RAW/claude.json" 2>>"$LOG"
  jq -r '.result // empty' "$RAW/claude.json" >"$RAW/report-draft.md"
  COST=$(jq -r '.total_cost_usd // "?"' "$RAW/claude.json")
  if [ -s "$RAW/report-draft.md" ] && [ "$(jq -r '.is_error' "$RAW/claude.json")" = false ]; then
    mv "$RAW/report-draft.md" "$OUT/REPORT.md"
    echo "Отчёт: $OUT/REPORT.md (стоимость разбора \$$COST)"
  else
    echo "!! разбор не удался (стоимость \$$COST): см. $RAW/claude.json и $LOG" >&2
    exit 1
  fi
else
  echo "Без разбора: сводка $OUT/summary.md, снимок $RAW/collect.txt. Разобрать в сессии — /secaudit --server $HOST"
fi
exit
}

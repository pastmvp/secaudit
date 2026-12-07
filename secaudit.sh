#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 mobileaddict
# Аудит безопасности своего проекта: сканеры + разбор Claude.
#
#   secaudit.sh <папка проекта> [--no-ai] [--budget 25] [--model opus]
#
# Отчёт — <проект>/docs/memory/secaudit/<дата_время>/REPORT.md (папку закрыть от git — см. README),
# сырые результаты сканеров — там же в raw/. Порядок, настройка и что проверяется — README.md рядом.
# Тело в { … exit; }: bash читает скрипт по ходу, правка файла во время прогона ломала бы его.
{
set -u
umask 077  # отчёт и сырые данные — список слабых мест: читает только владелец
# Через readlink: скрипт обычно вызывают по ссылке из ~/.local/bin, а hygiene.py и review.md лежат рядом с ним
DIR=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
CONF="${XDG_CONFIG_HOME:-$HOME/.config}/secaudit/config.sh"  # личные SECAUDIT_HOSTS / SECAUDIT_HOST_FILES
[ -f "$CONF" ] && . "$CONF" && export SECAUDIT_HOSTS SECAUDIT_HOST_FILES
# Живой сервер — отдельный режим: secaudit --server <ssh-алиас>
[ "${1:-}" = --server ] && { shift; exec bash "$DIR/server/server.sh" "$@"; }
[ $# -ge 1 ] && [ -d "$1" ] || { echo "использование: $0 <папка проекта> [--no-ai] [--budget USD] [--model M]
               $0 --server <ssh-алиас> [--no-ai] [--budget USD] [--model M]" >&2; exit 2; }
PROJ=$(cd "$1" && pwd); shift
AI=1; BUDGET=25; MODEL=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-ai) AI=0 ;;
    --budget) BUDGET="$2"; shift ;;
    --model) MODEL="$2"; shift ;;
    *) echo "неизвестный ключ: $1" >&2; exit 2 ;;
  esac
  shift
done
export PATH="$HOME/.local/bin:/opt/homebrew/bin:$PATH"
for t in gitleaks semgrep bandit osv-scanner uv jq; do
  command -v $t >/dev/null || { echo "нет $t — см. $DIR/README.md, «Установка»" >&2; exit 1; }
done
TRIVY=$(command -v trivy)  # необязателен: без него шаг образов в сводке — «не установлен»

STAMP=$(date +%Y-%m-%d_%H%M)
OUT="$PROJ/docs/memory/secaudit/$STAMP"
RAW="$OUT/raw"
mkdir -p "$RAW" || exit 1
PREV=$(ls -d "$PROJ"/docs/memory/secaudit/*/REPORT.md 2>/dev/null | grep -v "/$STAMP/" | tail -1)
LOG="$OUT/run.log"
step() { echo "== $*" | tee -a "$LOG"; }
{ gitleaks version; semgrep --version; bandit --version | head -1; osv-scanner --version | head -1; uv --version
  [ -n "$TRIVY" ] && trivy --version | head -1; } >>"$LOG" 2>&1

# Проект может быть подкаталогом другого репозитория (монорепо): корень и префикс — через git
TOP=$(git -C "$PROJ" rev-parse --show-toplevel 2>/dev/null)
REL=$(git -C "$PROJ" rev-parse --show-prefix 2>/dev/null)

# Копия без игнорируемого git (.env, .venv, data, docs/memory): сканеры и Claude видят только то,
# что может уйти в репо, — секреты и данные с диска во внешнюю модель не попадают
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
[ -n "$(ls -A "$SRC")" ] || { echo "!! копия проекта пуста — см. $LOG" | tee -a "$LOG" >&2; exit 1; }

# Проект не должен глушить сканеры своими настройками: у копии их нет (копии — в raw/scanner-configs/),
# сканеры идут с явными настройками, подавления в коде (# nosec, nosemgrep, gitleaks:allow) не действуют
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

step "секреты: история git"
if [ -n "$TOP" ]; then
  # --log-opts заменяет у gitleaks параметры git log целиком: --all и --full-history — вернуть вручную
  gitleaks git "$TOP" ${REL:+"--log-opts=--all --full-history -- $REL"} "${GL[@]}" --redact --no-banner --log-level error --exit-code 0 \
    --report-format json --report-path "$RAW/gitleaks-history.json" >>"$LOG" 2>&1
fi
step "секреты: рабочее дерево (без игнорируемого)"
gitleaks dir . "${GL[@]}" --redact --no-banner --log-level error --exit-code 0 \
  --report-format json --report-path "$RAW/gitleaks-tree.json" >>"$LOG" 2>&1

step "гигиена: опасные файлы, свои хосты и адреса, .gitignore, видимость репо"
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

step "зависимости: osv-scanner (lock-файлы всех экосистем + полное дерево Python через uv)"
# requirements*.txt обычно без транзитивных — разрешаем через uv под версию Python из Dockerfile
PYV=$(grep -hoE '^FROM python:([0-9]+\.[0-9]+)' Dockerfile* 2>/dev/null | head -1 | cut -d: -f2)
PYV=${PYV:-3.12}
for req in requirements*.txt pyproject.toml; do
  [ -f "$req" ] || continue
  d="$RAW/pylock/$req"; mkdir -p "$d"
  if [ "$req" = pyproject.toml ] && [ -f uv.lock ]; then
    uv export --no-config --frozen --no-hashes -q -o "$d/requirements.txt" >>"$LOG" 2>&1
  else
    # --no-build: метаданные только из колёс, setup.py чужих пакетов на маке не исполняется;
    # --no-config и явный PyPI: индекс из настроек проекта (uv.toml, [tool.uv]) не используется
    uv pip compile "$req" --no-config --default-index https://pypi.org/simple --python-version "$PYV" --no-build --no-header -q -o "$d/requirements.txt" >>"$LOG" 2>&1
  fi && continue
  # Не разрешилось (чаще всего пакет только в исходниках, а --no-build их не собирает): эти зависимости не проверены
  echo "!! $req не разрешился через uv — зависимости из него НЕ проверены (см. run.log; обычно пакет только в исходниках)" | tee -a "$LOG"
done
# Свои манифесты Python osv-scanner разрешает сам и берёт другие версии, чем pip, — на время прячем
for f in requirements*.txt pyproject.toml uv.lock; do [ -f "$f" ] && mv "$f" "$WORK/hidden/"; done
OSV_PATHS=(.); [ -d "$RAW/pylock" ] && OSV_PATHS+=("$RAW/pylock")
osv-scanner scan source -r --allow-no-lockfiles --config "$WORK/osv-scanner.toml" "${OSV_PATHS[@]}" --format json \
  --output-file "$RAW/osv.json" >>"$LOG" 2>&1
for f in "$WORK"/hidden/*; do [ -e "$f" ] && mv "$f" .; done
[ -f "$RAW/osv.json" ] && sed -i.bak "s|$SRC/|./|g; s|$RAW/pylock/|pylock/|g" "$RAW/osv.json" && rm -f "$RAW/osv.json.bak"

if [ -n "$TRIVY" ]; then
  step "trivy: базовые образы (Dockerfile, compose) и конфиги развёртывания"
  # Образы качаются из реестра без Docker. Временные файлы — в кэш: база ~1,5 ГБ, /tmp бывает маленьким
  TT="${XDG_CACHE_HOME:-$HOME/.cache}/secaudit/trivy-tmp"; mkdir -p "$TT" "$RAW/trivy"
  TR=(--quiet --skip-version-check --config "" --ignorefile "" --format json)
  python3 "$DIR/hygiene.py" --images . >"$WORK/images.txt"
  head -10 "$WORK/images.txt" >"$RAW/trivy/images.txt"
  [ "$(wc -l <"$WORK/images.txt")" -gt 10 ] && echo "!! trivy: образов больше 10, проверены первые 10" | tee -a "$LOG"
  while IFS= read -r img; do
    f="$RAW/trivy/$(printf '%s' "$img" | tr -c 'A-Za-z0-9._-' '_').json"
    TMPDIR="$TT" trivy image "${TR[@]}" --scanners vuln --ignore-unfixed --severity HIGH,CRITICAL \
      --output "$f" "$img" </dev/null >>"$LOG" 2>&1 \
      || { rm -f "$f"; echo "!! trivy: образ $img не скачался (свой, приватный реестр или нет сети) — см. run.log" | tee -a "$LOG"; }
  done <"$RAW/trivy/images.txt"
  TMPDIR="$TT" trivy config "${TR[@]}" --output "$RAW/trivy-config.json" . </dev/null >>"$LOG" 2>&1
fi

# Сводка: строка на каждый шаг — пропущенный шаг не должен выглядеть как «чисто»
{
  echo "# Сводка сканеров — $(basename "$PROJ"), $STAMP"
  echo
  echo "| Сканер | Находок | Файл |"
  echo "|---|---:|---|"
  cnt() {
    if [ -f "$RAW/$2" ]; then echo "| $1 | $(jq -r "$3" "$RAW/$2" 2>/dev/null || echo 'ошибка разбора') | raw/$2 |"
    else echo "| $1 | **не запускался** | $4 |"; fi
  }
  cnt "gitleaks, история" gitleaks-history.json 'length' "$([ -n "$TOP" ] && echo 'сбой — см. run.log' || echo 'не git-репозиторий')"
  cnt "gitleaks, дерево" gitleaks-tree.json 'length' "сбой — см. run.log"
  cnt "гигиена" hygiene.json 'if .note then "**пропущено:** " + .note else [.danger_files, .danger_in_history, .infra_ids, .tailnet_ips, .infra_in_history, .gitignore] | map(length) | add end' "сбой — см. run.log"
  cnt "semgrep" semgrep.json '.results | length' "сбой — см. run.log"
  cnt "bandit" bandit.json '.results | length' "$([ -n "$PYFILES" ] && echo 'сбой — см. run.log' || echo 'нет файлов .py')"
  # пустой results бывает и при чистых пакетах — «нет манифестов» только если osv не нашёл ни одного пакета
  OSV_PKGS=$(grep -oE 'found [0-9]+ packages' "$LOG" | awk '{s+=$2} END {print s+0}')
  OSVROW=$(cnt "osv-scanner, зависимости" osv.json "if (.results | length) == 0 then (if $OSV_PKGS > 0 then \"0 (пакетов: $OSV_PKGS)\" else \"нет манифестов\" end) else [.results[]?.packages[]?.vulnerabilities[]?] | length end" "сбой — см. run.log")
  # дерево Python не разрешилось — строка не должна выглядеть как «чисто»
  if grep -q "не разрешился через uv" "$LOG"; then
    [ "$OSV_PKGS" -gt 0 ] && OSVROW=$(printf '%s' "$OSVROW" | sed 's/ | raw\/osv.json |$/ (**частично** — см. ниже) | raw\/osv.json |/') \
      || OSVROW="| osv-scanner, зависимости | **не проверено** — дерево Python не разрешилось, см. ниже | raw/osv.json |"
  fi
  echo "$OSVROW"
  if [ -z "$TRIVY" ]; then echo "| trivy, базовые образы | не установлен (необязательно) | — |"
  elif [ ! -s "$RAW/trivy/images.txt" ]; then echo "| trivy, базовые образы | нет образов из реестра | — |"
  else
    TV=$(cat "$RAW"/trivy/*.json 2>/dev/null | jq -s '[.[].Results[]?.Vulnerabilities[]?] | length')
    echo "| trivy, базовые образы: $(wc -l <"$RAW/trivy/images.txt" | tr -d ' ') (HIGH/CRITICAL с исправлением) | ${TV:-ошибка разбора} | raw/trivy/ |"
  fi
  [ -n "$TRIVY" ] && cnt "trivy, конфиги развёртывания" trivy-config.json '[.Results[]?.Misconfigurations[]?] | length' "сбой — см. run.log"
  grep -q '^!! ' "$LOG" && echo && grep '^!! ' "$LOG"
  echo
  [ -n "$SCONF" ] && echo "Настройки сканеров из проекта не применялись:$SCONF (копии — raw/scanner-configs/)."
  echo "Подавления в коде не действуют, находки на этих строках учтены: $NOSUP."
  echo
  echo "Ошибки сканеров: $(grep -ciE 'error|traceback|fatal' "$LOG") строк в run.log."
} >"$OUT/summary.md"
cat "$OUT/summary.md"

if [ "$AI" = 1 ]; then
  step "разбор Claude (бюджет \$$BUDGET)"
  [ -n "$PREV" ] && cp "$PREV" "$OUT/prev-REPORT.md"
  # Защита сверх .gitignore: секреты, базы и ключи, которые он пропустил, в модель не уходят
  # (сканеры их уже видели — это находки гигиены и gitleaks), ссылки могли бы вести за пределы копии.
  # Опасные имена — тот же список, что в hygiene.py; плюс файлы, где gitleaks нашёл секрет
  find "$SRC" -type l -delete
  { python3 "$DIR/hygiene.py" --danger "$SRC"
    [ -f "$RAW/gitleaks-tree.json" ] && jq -j '[.[].File] | unique | .[] | . + "\u0000"' "$RAW/gitleaks-tree.json"
  } | while IFS= read -r -d '' f; do
    [ -f "$SRC/$f" ] && rm -f "$SRC/$f" && echo "скрыто от модели: $f"
  done | tee -a "$LOG"
  HIDDEN=$(grep -c '^скрыто от модели: ' "$LOG")
  [ "$HIDDEN" -gt 0 ] && echo "Скрыто от модели: $HIDDEN файл(ов) с секретами или опасными именами — список в run.log." >>"$OUT/summary.md"
  PROMPT="Текущий каталог — копия проекта $PROJ без файлов, игнорируемых git (.env, данные, .venv).
В отчёте пиши пути относительно корня проекта. Сырые результаты сканеров: $RAW, сводка: $OUT/summary.md.
Предыдущий отчёт: $([ -n "$PREV" ] && echo "$OUT/prev-REPORT.md" || echo нет).
Сделай аудит безопасности по инструкции ниже. Последним сообщением выведи весь отчёт целиком в Markdown,
без вступлений и без слов о том, что ты сделал, — он сохраняется в файл как есть.

$(cat "$DIR/review.md")"
  # Только чтение: --restricted убирает запуск команд и сеть, не грузит settings проекта и не пускает
  # файловые инструменты за пределы копии и папки прогона; dontAsk отклоняет всё, что не разрешено явно
  claude -p --restricted --strict-mcp-config --tools Read,Grep,Glob --permission-mode dontAsk \
    --add-dir "$OUT" --no-session-persistence --max-budget-usd "$BUDGET" ${MODEL:+--model "$MODEL"} \
    --output-format json "$PROMPT" >"$RAW/claude.json" 2>>"$LOG"
  # REPORT.md — только после успеха: неудачный ответ не должен стать «прошлым отчётом» следующего прогона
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
  echo "Без разбора: сводка $OUT/summary.md, сырые данные $RAW. Разобрать в сессии — /secaudit $PROJ"
fi
exit
}

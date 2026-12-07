#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 mobileaddict
"""Гигиена репозитория: что не должно попадать в git.

    python3 hygiene.py <проект> <файл-отчёта.json>
    python3 hygiene.py --danger <каталог>   # пути файлов с опасными именами, через \0

Проверяет отслеживаемые файлы (git ls-files), историю имён файлов и добавленных строк:
- файлы с опасными именами (.env, ключи, базы, сервисные аккаунты);
- имена и адреса своих серверов в дереве и в истории: Host/HostName из ~/.ssh/config, имена из
  SECAUDIT_HOSTS (через пробел), IP из файлов SECAUDIT_HOST_FILES (через двоеточие — например,
  свой реестр серверов), адреса tailnet 100.64.0.0/10;
- закрывает ли .gitignore .env и каталоги данных;
- видимость remote на GitHub (публичный репо — строже).
Значения в отчёт не пишутся целиком: только первые символы и место.
Режим --danger — для secaudit.sh: тот же список опасных имён убирает файлы из копии перед разбором.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys

PROJ = OUT = None  # задаются в __main__
SSH = os.path.expanduser("~/.ssh/config")
HOST_FILES = [os.path.expanduser(p) for p in os.environ.get("SECAUDIT_HOST_FILES", "").split(":") if p]
EXTRA_HOSTS = os.environ.get("SECAUDIT_HOSTS", "").split()
DANGER = re.compile(
    r"(^|/)(\.env(\.[^/]*)?|\.envrc|[^/]*\.env|[^/]*\.tfstate(\.[^/]*)?|id_(rsa|ed25519|ecdsa)[^/]*|[^/]*\.(pem|key|p12|pfx|jks|keystore|kdbx)"
    r"|[^/]*\.(db|sqlite3?)|[^/]*(credentials|service[-_]account|-sa)[^/]*\.json|age_key[^/]*|\.netrc|\.npmrc|\.pypirc)$",
    re.I,
)
SAFE = re.compile(r"\.(example|sample|template|dist)$", re.I)
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
TAILNET = ipaddress.ip_network("100.64.0.0/10")


def git(*args):
    # errors="replace": файл не в UTF-8 не должен ронять весь шаг
    return subprocess.run(["git", "-C", PROJ, *args], capture_output=True, text=True, errors="replace").stdout


def grep_lines(*args):
    """Строки git grep -z: путь, номер, текст. Делим только по переводу строки — splitlines резал бы и по \\x0c, \\u2028."""
    for line in git("grep", "-z", "-n", "-I", *args).split("\n"):
        parts = line.split("\0", 2)
        if len(parts) == 3:
            yield parts[0], int(parts[1]), parts[2]


def mask(v):
    return v[:4] + "…" if len(v) > 6 else v[:2] + "…"


def identifiers():
    """Свои хосты: алиасы и адреса из ssh-конфига, SECAUDIT_HOSTS, IP из SECAUDIT_HOST_FILES."""
    found = {v for v in EXTRA_HOSTS if len(v) >= 4}
    if os.path.exists(SSH):
        for line in open(SSH, encoding="utf-8", errors="replace"):
            m = re.match(r"\s*(host|hostname)\s+(.+)", line, re.I)
            if m:
                for v in m.group(2).split():
                    if "*" not in v and "?" not in v and len(v) >= 4 and v.lower() not in {"localhost", "127.0.0.1"}:
                        found.add(v)
    for path in HOST_FILES:
        if os.path.exists(path):
            found.update(IPV4.findall(open(path, encoding="utf-8", errors="replace").read()))
    keep = set()
    for v in found:
        try:
            ip = ipaddress.ip_address(v)
            if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast:
                continue  # 127.0.0.1, 0.0.0.0 — не свои адреса
        except ValueError:
            pass
        keep.add(v)
    return sorted(keep)


def tailnet(text):
    out = []
    for ip in IPV4.findall(text):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr in TAILNET and addr != TAILNET.network_address:  # сам диапазон 100.64.0.0/10 — не адрес
            out.append(ip)
    return out


def added_lines():
    """(коммит, путь от проекта, строка) для каждой добавленной строки во всей истории проекта."""
    prefix = git("rev-parse", "--show-prefix").strip()
    p = subprocess.Popen(["git", "-C", PROJ, "-c", "core.quotePath=false", "log", "--all", "-p", "-U0", "--no-color", "--no-renames",
                          "--format=@@commit %h", "--", "."], stdout=subprocess.PIPE, text=True, errors="replace")
    commit = path = None
    for line in p.stdout:
        if line.startswith("@@commit "):
            commit = line.split()[1]
        elif line.startswith("+++ "):
            path = line[6:].rstrip("\n") if line.startswith("+++ b/") else None
            if path and path.startswith(prefix):
                path = path[len(prefix):]
        elif path and line.startswith("+"):
            yield commit, path, line[1:]
    p.wait()


def list_danger(root):
    """Для secaudit.sh: файлы под root с опасными именами, пути от root через \\0."""
    for d, _, files in os.walk(root):
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), root)
            if DANGER.search(rel) and not SAFE.search(rel):
                sys.stdout.write(rel + "\0")


DOCKERFILE = re.compile(r"(^|/)(Dockerfile[^/]*|[^/]*\.[Dd]ockerfile|Containerfile[^/]*)$")
COMPOSE = re.compile(r"(^|/)(docker-)?compose[^/]*\.ya?ml$")


def compose_images(text):
    """image: тех сервисов compose, у которых нет build: (свой образ из реестра не скачать)."""
    out, block, indent, inside = [], [], None, False

    def flush():
        imgs = [m.group(1) for m in (re.match(r"\s+image:\s*['\"]?([^'\"\s#]+)", s) for s in block) if m]
        if imgs and not any(re.match(r"\s+build:", s) for s in block):
            out.append(imgs[0])

    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip())
        if ind == 0:
            if inside:
                flush()
            block, indent, inside = [], None, line.startswith("services:")
        elif inside:
            indent = ind if indent is None else indent
            if ind == indent:  # следующий сервис
                flush()
                block = []
            else:
                block.append(line)
    if inside:
        flush()
    return out


def list_images(root):
    """Для secaudit.sh: образы из реестров — FROM в Dockerfile и image: в compose, по строке.
    Стадии сборки, scratch и ссылки с переменными (${...}) пропускаются: их не скачать как есть."""
    found = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", "node_modules")]
        for f in files:
            rel = os.path.relpath(os.path.join(d, f), root)
            if not (DOCKERFILE.search(rel) or COMPOSE.search(rel)):
                continue
            try:
                text = open(os.path.join(d, f), encoding="utf-8", errors="replace").read()
            except OSError:
                continue
            if COMPOSE.search(rel):
                found += compose_images(text)
                continue
            stages = {"scratch"}
            for m in re.finditer(r"(?im)^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", text):
                if m.group(1).lower() not in stages:
                    found.append(m.group(1))
                if m.group(2):
                    stages.add(m.group(2).lower())
    uniq = []
    for ref in found:
        if "$" not in ref and ref not in uniq:
            uniq.append(ref)
    sys.stdout.write("".join(r + "\n" for r in uniq))


def main():
    res = {"danger_files": [], "danger_in_history": [], "infra_ids": [], "tailnet_ips": [], "infra_in_history": [],
           "gitignore": [], "remote": []}
    # Проект может быть подкаталогом репозитория: git -C PROJ сам ограничит ls-files/grep поддеревом
    if subprocess.run(["git", "-C", PROJ, "rev-parse", "--show-toplevel"], capture_output=True).returncode != 0:
        res["note"] = "не git-репозиторий — проверки истории и отслеживаемых файлов пропущены"
        json.dump(res, open(OUT, "w"), ensure_ascii=False, indent=1)
        return
    tracked = [f for f in git("ls-files", "-z").split("\0") if f]
    for f in tracked:
        if DANGER.search(f) and not SAFE.search(f):
            res["danger_files"].append(f)
    # Файл мог быть удалён из дерева, но остаться в истории
    prefix = git("rev-parse", "--show-prefix").strip()  # log --name-only даёт пути от корня репо
    hist = {f[len(prefix):] for f in git("log", "--all", "--diff-filter=A", "--name-only", "--format=", "--", ".").split("\n")
            if f.startswith(prefix)}
    for f in sorted(hist - set(tracked)):
        if f and DANGER.search(f) and not SAFE.search(f):
            res["danger_in_history"].append(f)

    ids = identifiers()
    id_res = [re.compile(r"(?<![\w.-])" + re.escape(v) + r"(?![\w-])") for v in ids]
    seen = set()  # (файл, значение) из дерева — в истории повторно не показываем
    if ids:
        args = ["-F", "-w"]
        for v in ids:
            args += ["-e", v]
        for path, ln, text in grep_lines(*args):  # -z — двоеточие в имени файла не ломает разбор
            hit = next((v for v, r in zip(ids, id_res) if r.search(text)), None)
            if hit:
                res["infra_ids"].append({"file": path, "line": ln, "value": mask(hit)})
                seen.add((path, hit))
    for path, ln, text in grep_lines("-E", r"(^|[^0-9.])100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}"):
        for ip in tailnet(text):
            res["tailnet_ips"].append({"file": path, "line": ln, "value": mask(ip)})
            seen.add((path, ip))
    # Удаление из дерева не убирает адрес из истории: смотрим добавленные строки всех коммитов
    for commit, path, text in added_lines():
        for v in [v for v, r in zip(ids, id_res) if r.search(text)] + tailnet(text):
            if (path, v) not in seen:
                seen.add((path, v))
                res["infra_in_history"].append({"commit": commit, "file": path, "value": mask(v)})

    for probe in [".env", ".env.local", "data/x.db", "x.sqlite", "docs/memory/x.md"]:
        if subprocess.run(["git", "-C", PROJ, "check-ignore", "-q", probe]).returncode != 0:
            res["gitignore"].append(f"{probe} — НЕ игнорируется")

    # Без авторизации: аккаунтов gh несколько, а «видит ли репо посторонний» — ровно этот вопрос
    for url in sorted(set(re.findall(r"github\.com[:/]([\w.-]+/[\w.-]+?)(?:\.git)?\s", git("remote", "-v")))):
        code = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "15",
                               f"https://github.com/{url}"], capture_output=True, text=True).stdout
        vis = {"200": "ПУБЛИЧНЫЙ", "404": "закрытый"}.get(code, f"неизвестно (HTTP {code})")
        res["remote"].append({"repo": url, "visibility": vis})

    json.dump(res, open(OUT, "w"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    if sys.argv[1] == "--danger":
        list_danger(sys.argv[2])
    elif sys.argv[1] == "--images":
        list_images(sys.argv[2])
    else:
        PROJ, OUT = os.path.abspath(sys.argv[1]), sys.argv[2]
        main()

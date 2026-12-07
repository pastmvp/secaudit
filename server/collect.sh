# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 mobileaddict
# Read-only server snapshot for `secaudit --server`. Executed on the target host via `ssh <alias> 'bash -s'`.
# Strictly read-only: installs nothing, restarts nothing, never runs apt update. Never prints secrets:
# SSH keys are reported as fingerprints, passwords as lengths, secret files as path and permissions.
export LC_ALL=C PATH=$PATH:/usr/sbin:/sbin:/usr/local/sbin
sec() { printf '\n=== %s\n' "$1"; }
N="nice -n 19"; command -v ionice >/dev/null && N="$N ionice -c3"
SUDO=""; [ "$(id -u)" != 0 ] && sudo -n true 2>/dev/null && SUDO="sudo -n"
TMPF=$(mktemp) || exit 1
trap 'rm -f "$TMPF"' EXIT

sec whoami; echo "$(id) sudo_nopass=$([ -n "$SUDO" ] && echo yes || echo no)"
[ "$(id -u)" != 0 ] && [ -z "$SUDO" ] && echo "WARNING: neither root nor passwordless sudo — some sections will be empty"
sec host; hostnamectl 2>/dev/null | grep -E 'Operating|Kernel|Virtualization|Hardware'; uptime; nproc
free -m | head -2; df -h -x tmpfs -x devtmpfs -x overlay 2>/dev/null
sec reboot_required; [ -f /var/run/reboot-required ] && { echo YES; head -20 /var/run/reboot-required.pkgs 2>/dev/null; } || echo no
sec kernels; echo "running=$(uname -r)"; echo "newest=$(ls -1 /boot/ 2>/dev/null | sed -n 's/^vmlinuz-//p' | sort -V | tail -1)"
command -v canonical-livepatch >/dev/null && $SUDO canonical-livepatch status 2>/dev/null | head -5
sec listen; $SUDO ss -tulnpH 2>/dev/null
sec ufw; $SUDO ufw status verbose 2>/dev/null || echo "ufw: missing or insufficient permissions"
sec nft_tables; $SUDO nft list tables 2>/dev/null
sec nft; $SUDO nft list ruleset 2>/dev/null | grep -vE '^\s*$' | head -200
sec iptables; $SUDO iptables -S 2>/dev/null | head -100; echo '--- nat'; $SUDO iptables -t nat -S 2>/dev/null | head -50
echo '--- ip6'; $SUDO ip6tables -S 2>/dev/null | head -40
sec ip_addrs; ip -br addr 2>/dev/null
sec sshd; $SUDO sshd -T 2>/dev/null | grep -iE '^(port|listenaddress|permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|permitemptypasswords|x11forwarding|allowtcpforwarding|gatewayports|permittunnel|maxauthtries|maxstartups|allowusers|allowgroups|denyusers|authenticationmethods|usepam|loglevel|clientaliveinterval)\b'
sec ssh_version; ssh -V 2>&1
# On Ubuntu 22.10+, sshd port may be controlled by ssh.socket rather than sshd_config
sec ssh_socket; systemctl is-active ssh.socket 2>/dev/null; systemctl cat ssh.socket 2>/dev/null | grep -E '^ListenStream'
sec authorized_keys
for f in /root/.ssh/authorized_keys /root/.ssh/authorized_keys2 /home/*/.ssh/authorized_keys; do
  $SUDO test -f "$f" || continue
  echo "$f perm=$($SUDO stat -c '%a %U' "$f")"
  $SUDO cat "$f" | grep -vE '^\s*(#|$)' | while IFS= read -r l; do
    printf '%s\n' "$l" | ssh-keygen -lf /dev/stdin 2>/dev/null | sed 's/^/  /'
  done
  $SUDO grep -cE '(^|,)(command|from|restrict)[=, ]' "$f" | sed 's/^/  restricted_lines=/'
done
sec users_shell; awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {print $1":uid="$3":"$7}' /etc/passwd
sec uid0; awk -F: '$3==0{print $1}' /etc/passwd
sec passwd_status
for u in $(awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/{print $1}' /etc/passwd); do $SUDO passwd -S "$u" 2>/dev/null; done
sec sudoers; $SUDO grep -rhvE '^\s*(#|$|Defaults)' /etc/sudoers /etc/sudoers.d/ 2>/dev/null
getent group sudo; getent group wheel; getent group docker; getent group adm
sec updates
st=/var/lib/apt/periodic/update-success-stamp
[ -f $st ] && echo "apt lists updated: $(stat -c %y $st | cut -d. -f1)"
apt list --upgradable 2>/dev/null | grep -c upgradable | sed 's/^/upgradable_total=/'
apt list --upgradable 2>/dev/null | grep -c -- '-security' | sed 's/^/upgradable_security=/'
apt list --upgradable 2>/dev/null | grep -- '-security' | cut -d' ' -f1,2 | head -60
sec unattended; cat /etc/apt/apt.conf.d/20auto-upgrades 2>/dev/null
echo "service=$(systemctl is-active unattended-upgrades 2>/dev/null) enabled=$(systemctl is-enabled unattended-upgrades 2>/dev/null)"
$SUDO tail -n 3 /var/log/unattended-upgrades/unattended-upgrades.log 2>/dev/null
sec fail2ban; echo "active=$(systemctl is-active fail2ban 2>/dev/null)"; $SUDO fail2ban-client status 2>/dev/null
$SUDO fail2ban-client status sshd 2>/dev/null | grep -E 'Currently|Total'
sec crowdsec; systemctl is-active crowdsec 2>/dev/null
sec ssh_auth_24h
# sshd logs either to systemd journal or via rsyslog to auth.log (/var/log/secure): check journal first,
# fall back to files for today/yesterday (avoid double-counting when both hold the same lines)
$SUDO journalctl -u ssh -u sshd --since '-24h' --no-pager 2>/dev/null | grep sshd >"$TMPF"
SRC_AUTH=journal
if ! [ -s "$TMPF" ]; then
  SRC_AUTH=files
  for f in /var/log/auth.log /var/log/secure; do $SUDO tail -n 50000 "$f" 2>/dev/null | grep sshd; done \
    | awk -v d1="$(date +%F)" -v d2="$(date -d yesterday +%F 2>/dev/null)" \
          -v c1="$(date '+%b %e')" -v c2="$(date -d yesterday '+%b %e' 2>/dev/null)" \
      'index($0,d1)==1 || index($0,d2)==1 || index($0,c1)==1 || index($0,c2)==1' >"$TMPF"
fi
LOGIN='Accepted (password|publickey|keyboard-interactive|gssapi)'
echo "source=$SRC_AUTH failed=$(grep -cE 'Failed password|Invalid user|authentication failure' "$TMPF") accepted=$(grep -cE "$LOGIN" "$TMPF")"
grep -E "$LOGIN" "$TMPF" | awk '{for(i=1;i<=NF;i++){if($i=="Accepted")m=$(i+1); if($i=="for")u=$(i+1); if($i=="from")ip=$(i+1)}; print m, u, ip}' \
  | sort | uniq -c | sort -rn | head -10
sec last_logins
# Ubuntu 25.10+ uses wtmpdb instead of wtmp, leaving `last` empty
if command -v wtmpdb >/dev/null; then $SUDO wtmpdb last -n 20 2>/dev/null
elif command -v last >/dev/null; then $SUDO last -a -n 20 2>/dev/null
else echo "neither last nor wtmpdb available — see journal (ssh_auth_24h)"; fi | grep -v '^$' | head -20
sec services_running; systemctl list-units --type=service --state=running --no-legend --plain 2>/dev/null | awk '{print $1}'
sec failed_units; systemctl --failed --no-legend --plain 2>/dev/null
sec timers; systemctl list-timers --all --no-legend --plain 2>/dev/null | awk '{print $(NF-1), $NF}' | head -40
sec cron
for u in root $(awk -F: '$3>=1000 && $3<65534{print $1}' /etc/passwd); do
  c=$($SUDO crontab -l -u "$u" 2>/dev/null | grep -vE '^\s*(#|$)'); [ -n "$c" ] && { echo "[$u]"; echo "$c"; }
done
ls /etc/cron.d 2>/dev/null
sec docker
if command -v docker >/dev/null; then
  $SUDO docker version --format 'server={{.Server.Version}}' 2>/dev/null
  $SUDO docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null
  echo '--- inspect'
  ids=$($SUDO docker ps -q 2>/dev/null)
  [ -n "$ids" ] && $SUDO docker inspect --format '{{.Name}} priv={{.HostConfig.Privileged}} user="{{.Config.User}}" net={{.HostConfig.NetworkMode}} pid={{.HostConfig.PidMode}} capadd={{.HostConfig.CapAdd}} restart={{.HostConfig.RestartPolicy.Name}} mounts=[{{range .Mounts}}{{.Source}}:{{.Destination}}:{{if .RW}}rw{{else}}ro{{end}} {{end}}]' $ids
  echo '--- daemon.json'; cat /etc/docker/daemon.json 2>/dev/null
  echo '--- DOCKER-USER'; $SUDO iptables -S DOCKER-USER 2>/dev/null
fi
# Root `docker ps` does not list other users' rootless Docker containers — check their sockets too
for s in /run/user/*/docker.sock; do
  [ -S "$s" ] || continue
  echo "rootless docker: $s"
  command -v docker >/dev/null && [ "$(id -u)" = 0 ] || continue
  DOCKER_HOST="unix://$s" docker ps -a --format '  ps: {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null
  ids=$(DOCKER_HOST="unix://$s" docker ps -q 2>/dev/null)
  [ -n "$ids" ] && DOCKER_HOST="unix://$s" docker inspect --format '  {{.Name}} priv={{.HostConfig.Privileged}} user="{{.Config.User}}" net={{.HostConfig.NetworkMode}} mounts=[{{range .Mounts}}{{.Source}}:{{.Destination}}:{{if .RW}}rw{{else}}ro{{end}} {{end}}]' $ids 2>/dev/null
done
sec web_nginx
command -v nginx >/dev/null && { nginx -v 2>&1; $SUDO nginx -T 2>/dev/null | grep -E '^\s*(server_name|listen|ssl_protocols|ssl_ciphers|autoindex|add_header|server_tokens|auth_basic|allow|deny|proxy_pass|root)\b' | sed 's/^\s*//' | sort | uniq -c | sort -rn | head -120; }
sec web_apache; command -v apache2ctl >/dev/null && { apache2ctl -v 2>/dev/null | head -1; $SUDO apache2ctl -S 2>/dev/null | head -40; }
sec web_caddy; command -v caddy >/dev/null && { caddy version; $SUDO cat /etc/caddy/Caddyfile 2>/dev/null | grep -vE '^\s*(#|$)' | head -60; }
sec certs; $SUDO certbot certificates 2>/dev/null | grep -E 'Certificate Name|Domains|Expiry'
for c in $($SUDO find /etc/letsencrypt/live /etc/ssl/xui /root/cert /usr/local/x-ui -maxdepth 3 \( -name 'fullchain*.pem' -o -name '*.crt' \) 2>/dev/null | head -20); do
  echo "$c: $($SUDO openssl x509 -in "$c" -noout -enddate -subject 2>/dev/null | tr '\n' ' ')"
done
sec php; command -v php >/dev/null && php -v 2>/dev/null | head -1; ls /etc/php 2>/dev/null
sec wordpress
$SUDO find /var/www /home /srv /opt -maxdepth 5 -name wp-config.php 2>/dev/null | while IFS= read -r f; do
  d=$(dirname "$f"); v=$($SUDO grep -m1 "wp_version =" "$d/wp-includes/version.php" 2>/dev/null | cut -d"'" -f2)
  echo "$d wp=$v cfg_perm=$($SUDO stat -c '%a %U:%G' "$f") debug=$($SUDO grep -cE "WP_DEBUG'\s*,\s*true" "$f") xmlrpc=$([ -f "$d/xmlrpc.php" ] && echo present) disallow_file_edit=$($SUDO grep -c DISALLOW_FILE_EDIT "$f")"
done
sec webroot_leaks
$SUDO $N find /var/www /srv /home -maxdepth 6 \( -name .git -o -name .env -o -name '*.sql' -o -name '*.sql.gz' -o -name '*.bak' -o -name 'backup*.zip' -o -name '*.tar.gz' -o -name phpinfo.php -o -name adminer.php \) -not -path '*/node_modules/*' 2>/dev/null | head -60
sec secrets_readable
# World-readable matters only if every parent directory allows o+x: a 644 file inside /root (700) is unreachable
$SUDO $N find /root /home /opt /srv /etc /var/www /var/lib -xdev -maxdepth 6 -type f \( -name '.env' -o -name '*.env' -o -name 'id_rsa' -o -name 'id_ed25519' -o -name '*.pem' -o -name '*.key' -o -name 'wp-config.php' -o -name '*.db' -o -name '*.db-wal' -o -name '*.db-shm' -o -name '*.db-journal' -o -name '*.sqlite*' -o -name '*.kdbx' -o -name 'credentials*' \) -perm /o+r \
  -not -path '/etc/ssl/certs/*' -not -path '/etc/pki/*' -not -path '*/node_modules/*' -not -path '/etc/letsencrypt/archive/*' \
  -not -path '/var/lib/dpkg/*' -not -path '/var/lib/apt/*' -not -path '/var/lib/docker/overlay2/*' -not -path '/var/lib/fwupd/*' \
  -not -path '/var/lib/command-not-found/*' -not -path '/var/lib/ucf/*' -not -name 'fullchain*' -not -name 'chain*' -not -name 'cert*.pem' 2>/dev/null | head -80 |
while IFS= read -r f; do
  d=$(dirname "$f"); open=yes
  while [ "$d" != / ]; do $SUDO find "$d" -maxdepth 0 -perm -o+x 2>/dev/null | grep -q . || { open="no ($d)"; break; }; d=$(dirname "$d"); done
  echo "$($SUDO stat -c '%a %U:%G' "$f") $f reachable=$open"
done
sec home_perms; ls -ld /root /home/* 2>/dev/null
sec suspicious; $SUDO cat /etc/ld.so.preload 2>/dev/null && echo "^^ ld.so.preload is NOT empty"
$SUDO find /tmp /var/tmp /dev/shm -xdev -type f -perm /111 2>/dev/null | head -20
echo '--- top cpu'; ps -eo user,pid,pcpu,pmem,etime,comm --sort=-pcpu | head -12
sec sysctl
for k in net.ipv4.ip_forward net.ipv4.tcp_syncookies net.ipv4.conf.all.rp_filter net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_source_route net.ipv4.tcp_migrate_req kernel.kptr_restrict kernel.dmesg_restrict kernel.unprivileged_bpf_disabled fs.protected_symlinks; do
  echo "$k=$(sysctl -n "$k" 2>/dev/null)"
done
sec apparmor; $SUDO aa-status 2>/dev/null | head -3
sec time_sync; timedatectl 2>/dev/null | grep -E 'synchronized|NTP'
sec xui
if [ -f /etc/x-ui/x-ui.db ] && command -v sqlite3 >/dev/null; then
  $SUDO sqlite3 /etc/x-ui/x-ui.db "select key, case when key in ('webBasePath','subPath') then 'len='||length(value) else value end from settings where key in ('webPort','webListen','webBasePath','webCertFile','webDomain','subEnable','subPort','subListen','subPath','subCertFile','sessionMaxAge','tgBotEnable');" 2>/dev/null
  $SUDO sqlite3 /etc/x-ui/x-ui.db "select count(*)||' users, password_len=' || group_concat(length(password)) from users;" 2>/dev/null
  echo "x-ui version: $($SUDO /usr/local/x-ui/x-ui -v 2>/dev/null | head -1)"
elif [ -d /etc/x-ui ]; then echo "x-ui present, sqlite3 missing"; fi
sec tailscale; command -v tailscale >/dev/null && { tailscale version 2>/dev/null | head -1; $SUDO tailscale status --self --peers=false 2>/dev/null | head -2; }
sec backups_hint; ls -d /root/backup* /var/backups/* /opt/*backup* 2>/dev/null | head
systemctl list-timers --all --no-legend --plain 2>/dev/null | grep -iE 'backup|dump|restic|borg' | awk '{print $NF}'
$SUDO crontab -l 2>/dev/null | grep -iE 'backup|dump|restic|borg|rsync' | head
sec done

#!/usr/bin/env bash
# Read-only local privilege-escalation enumeration; emits [VECTOR] lines for privesc.sh.

export LC_ALL=C 2>/dev/null || true
w()   { printf '%s\n' "$*"; }
sec() { printf '\n## %s\n' "$*"; }

sec "context"
w "user: $(id 2>/dev/null)"
w "host: $(uname -a 2>/dev/null)"
[ -r /etc/os-release ] && grep -E '^(NAME|VERSION)=' /etc/os-release 2>/dev/null

sec "sudo"
SUDO=$(sudo -n -l 2>/dev/null)
if [ -n "$SUDO" ]; then
  printf '%s\n' "$SUDO"
  printf '%s\n' "$SUDO" | grep -qi 'NOPASSWD' && w "[VECTOR] sudo-nopasswd: $(printf '%s' "$SUDO" | grep -i NOPASSWD | tr -s ' ')"
  printf '%s\n' "$SUDO" | grep -qiE '\(ALL(\s*:\s*ALL)?\)\s*ALL' && w "[VECTOR] sudo-all: user may run ALL commands as root"
fi

sec "suid/sgid binaries"
find / -perm -4000 -type f 2>/dev/null | head -100 > /tmp/.suid.$$ || true
cat /tmp/.suid.$$ 2>/dev/null
for b in nmap vim view find bash more less nano cp mv awk python python2 python3 perl ruby php env tar zip gdb docker dd systemctl; do
  grep -qE "/$b\$" /tmp/.suid.$$ 2>/dev/null && w "[VECTOR] suid-gtfobins: $b"
done
rm -f /tmp/.suid.$$ 2>/dev/null

sec "capabilities"
if command -v getcap >/dev/null 2>&1; then
  getcap -r / 2>/dev/null | head -40
  getcap -r / 2>/dev/null | grep -qiE 'cap_setuid|cap_dac_(read_search|override)' \
    && w "[VECTOR] caps: binary has privesc capability (cap_setuid/cap_dac_*)"
fi

sec "groups"
id 2>/dev/null | grep -qiE '\bdocker\b' && w "[VECTOR] docker-group: member of 'docker' (mount host FS in container)"
id 2>/dev/null | grep -qiE '\blxd\b'    && w "[VECTOR] lxd-group: member of 'lxd' (privileged container)"
id 2>/dev/null | grep -qiE '\bdisk\b'   && w "[VECTOR] disk-group: raw disk access (debugfs)"

sec "writable sensitive files"
[ -w /etc/passwd ]  && w "[VECTOR] writable-passwd: /etc/passwd is writable"
[ -w /etc/shadow ]  && w "[VECTOR] writable-shadow: /etc/shadow is writable"
[ -w /etc/sudoers ] && w "[VECTOR] writable-sudoers: /etc/sudoers is writable"
for d in $(printf '%s' "${PATH:-}" | tr ':' ' '); do
  [ -w "$d" ] && w "[VECTOR] writable-path: $d in \$PATH is writable"
done

sec "cron"
cat /etc/crontab 2>/dev/null | grep -vE '^\s*#' | grep -E '\S'
ls -la /etc/cron.* 2>/dev/null | head -30
for f in $(grep -hoE '/[A-Za-z0-9_./-]+\.(sh|py|pl)' /etc/crontab /etc/cron.d/* 2>/dev/null | sort -u); do
  [ -w "$f" ] && w "[VECTOR] writable-cron: $f runs from cron and is writable"
done

sec "kernel / known-exploit surface"
KV=$(uname -r 2>/dev/null)
w "kernel: $KV"
[ -u "$(command -v pkexec 2>/dev/null)" ] 2>/dev/null && w "[VECTOR] pwnkit: pkexec is SUID (CVE-2021-4034)"
case "$KV" in
  5.8*|5.9*|5.1[0-6]*) w "[VECTOR] dirtypipe: kernel $KV in Dirty Pipe range (CVE-2022-0847)" ;;
esac

sec "interesting credentials / files"
grep -rilE 'password|passwd|secret|api[_-]?key' /var/www /opt /home /etc 2>/dev/null | grep -vE '/proc/|/sys/' | head -20
ls -la /home/*/.ssh/id_* 2>/dev/null
[ -r /root/.bash_history ] && w "[VECTOR] readable-root-history: /root/.bash_history is readable"

sec "flags (CTF)"
find / \( -name 'user.txt' -o -name 'root.txt' -o -name 'flag.txt' -o -name 'flag' \) -type f 2>/dev/null | head -10

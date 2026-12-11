#!/usr/bin/env bash
#
# tools/ia32.sh - 32-bit programs and 32-bit system calls on / off (kernel arg
# ia32_emulation=off, Linux 6.7+). Off by default (kargs section, IA32_EMULATION); on only
# for Steam (its client and many games are 32-bit). A change works from the next boot.
#
#   sudo tools/ia32.sh status    this boot (a 96-byte 32-bit test program) and the next one
#   sudo tools/ia32.sh on        Steam: the arg deleted, then: systemctl reboot
#   sudo tools/ia32.sh off       back to the default, then: systemctl reboot
#
# Off: the kernel refuses 32-bit programs ("Exec format error"; once in the kernel log:
# "32-bit emulation disabled. You can reenable with ia32_emulation=on") and has no 32-bit
# system call entry (int 0x80, sysenter) for any process: less kernel code an exploit can
# reach. sectop's posture row ia32-off warns while it is on. A later run of the kargs
# section puts the arg back (the default).
#
set -uo pipefail

ARG=ia32_emulation=off
CMDLINE=/proc/cmdline

say() { printf 'ia32: %s\n' "$*"; }
die() { printf 'ia32: %s\n' "$*" >&2; exit 1; }

# ia32_state "<kernel args>": on | off, as the kernel reads them: the last ia32_emulation=
# wins (kstrtobool: y, t, 1, on = on; n, f, 0, off = off); none = on (Fedora's kernel has
# 32-bit on by default)
ia32_state() {
  local w v st=on
  local -a words
  read -ra words <<< "$1"
  for w in "${words[@]}"; do
    [[ $w == ia32_emulation=* ]] || continue
    v=${w#*=}
    v=${v,,}
    case $v in
      of*) st=off ;;
      on*|y*|t*|1*) st=on ;;
      n*|f*|0*) st=off ;;
    esac
  done
  echo "$st"
}

# ia32_words "<kernel args>": every ia32_emulation=... word, one per line
ia32_words() {
  local w
  local -a words
  read -ra words <<< "$1"
  for w in "${words[@]}"; do
    if [[ $w == ia32_emulation=* ]]; then echo "$w"; fi
  done
  return 0
}

# ia32_probe: on | off | ? - runs a 96-byte 32-bit program (i386 ELF: exit(42) through
# int 0x80) from a temp folder. 42 = 32-bit runs; ENOEXEC = refused; anything else = ?
ia32_probe() {
  local d r
  d=$(mktemp -d) || { echo "?"; return 0; }
  r=$(python3 -I - "$d/t32" <<'PY'
import errno, os, struct, subprocess, sys
code = bytes([0xb8, 1, 0, 0, 0,        # mov eax, 1  (exit)
              0xbb, 42, 0, 0, 0,       # mov ebx, 42
              0xcd, 0x80])             # int 0x80
base, eh, ph = 0x08048000, 52, 32
size = eh + ph + len(code)
head = struct.pack("<4s5B7sHHIIIIIHHHHHH", b"\x7fELF", 1, 1, 1, 0, 0, bytes(7),
                   2, 3, 1, base + eh + ph, eh, 0, 0, eh, ph, 1, 0, 0, 0)
prog = struct.pack("<8I", 1, 0, base, base, size, size, 5, 0x1000)
path = sys.argv[1]
with open(path, "wb") as f:
    f.write(head + prog + code)
os.chmod(path, 0o700)
try:
    rc = subprocess.run([path], timeout=10).returncode
    print("on" if rc == 42 else "?")
except OSError as e:
    print("off" if e.errno == errno.ENOEXEC else "?")
PY
  ) || r="?"
  rm -rf "$d"
  echo "${r:-?}"
}

main() {
  local cmd=${1:-status} have now next probe w
  local -a args=()
  case $cmd in
    on|off|status) ;;
    *) echo "usage: sudo tools/ia32.sh on|off|status" >&2; exit 2 ;;
  esac
  [[ $# -le 1 ]] || die "one word: on, off or status"
  [[ $(id -u) -eq 0 ]] || die "run with sudo (the admin)"
  command -v rpm-ostree >/dev/null || die "no rpm-ostree"
  have=$(rpm-ostree kargs) || die "rpm-ostree kargs failed"
  now=$(ia32_state "$(cat "$CMDLINE")")
  next=$(ia32_state "$have")
  case $cmd in
    on)
      if [[ $next == on ]]; then
        say "already on from the next boot"
      else
        while read -r w; do args+=("--delete=$w"); done < <(ia32_words "$have")
        rpm-ostree kargs "${args[@]}" >/dev/null || die "rpm-ostree kargs ${args[*]} failed"
        next=on
      fi ;;
    off)
      if [[ $next == off ]]; then
        say "already off from the next boot"
      else
        while read -r w; do args+=("--delete=$w"); done < <(ia32_words "$have")
        args+=("--append=$ARG")
        rpm-ostree kargs "${args[@]}" >/dev/null || die "rpm-ostree kargs ${args[*]} failed"
        next=off
      fi ;;
  esac
  probe=$(ia32_probe)
  say "this boot: kernel arg says $now, a 32-bit test program: $probe (on = it ran, off = refused)"
  say "next boot: $next"
  if [[ $now != "$next" ]]; then say "works after a reboot: systemctl reboot"; fi
  return 0
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi

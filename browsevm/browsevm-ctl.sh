#!/usr/bin/env bash
#
# browsevm-ctl - start / stop the throwaway browsing VM (docs/browsevm.md)
#
# Installed as /usr/local/sbin/browsevm-ctl by "browsevm.sh install". Run as root by
# browsevm@<browser>.service only: the daily user starts / stops those units (polkit
# rule) and never talks to libvirt itself (libvirt access = root).
#
#   browsevm-ctl start <brave> [<domain xml>]
#                        a transient domain from /etc/browsevm/domain.xml (or the given
#                        file: browsevm.sh report only; root's, not writable by others)
#                        with the browser in its SMBIOS OEM string (the guest's kiosk
#                        runs that one), a tmpfs for the VM's disk, new empty overlay on
#                        the base image in it, network "browse" up, /run/browsevm for the
#                        SPICE socket, virsh create, socket handed to the viewing user
#                        (group, 0660, the VM's MCS pair). Refused while the base image
#                        is being rebuilt (browsevm.sh build / update hold BUILD_LOCK).
#   browsevm-ctl stop    virsh shutdown, destroy after STOP_SECS (the transient domain is
#                        gone then), tmpfs unmounted (the overlay with it), base image back
#                        to root 0600 + its file context, network down, /run/browsevm
#                        removed
#
# Transient: libvirt keeps no definition of this VM (/etc/libvirt/qemu/browsevm.xml).
# Before 2026-12-07 every start re-defined it to set the browser, and AIDE reported that
# file as changed after each session; now a change there is a real alarm.
#
# The base image is never the VM's disk: it is the backing file of the overlay, which
# libvirt labels virt_content_t (read-only for every VM process). Whatever a session
# wrote is in the overlay, and the overlay lives in RAM only (tmpfs, RUN_SIZE at most):
# nothing of a session ever reaches the disk, and nothing is left after the stop. A full
# tmpfs pauses the VM (write error); closing the window ends it like any session.
#
set -uo pipefail

DOM=browsevm
NET=browse
BASE=/var/lib/libvirt/images/browsevm-base.qcow2   # same paths in browsevm.sh
RUNDISK=/var/lib/libvirt/browsevm-run               # mount point of the tmpfs
RUNIMG=$RUNDISK/browsevm-run.qcow2
RUN_SIZE=2g                              # most a session can write (RAM, only what is used)
RUN=/run/browsevm
SOCK=$RUN/spice.sock
VIEW_USER_FILE=/etc/browsevm/view-user   # one line: the user who may view (written by install)
XML=/etc/browsevm/domain.xml             # the domain every start is made from (written by install)
XML_UID=0                                # its owner (root); tests set their own
QEMU_USER=qemu                           # user of the QEMU process (qemu.conf default)
SOCK_TYPE=qemu_var_run_t                 # svirt_t may create a socket in a dir of this type
SOCK_WAIT=30                             # x 0.5 s
STOP_SECS=20
BUILD_LOCK=/run/browsevm-build.lock      # held by browsevm.sh build / update (same path there)
BROWSERS=(brave)   # Mullvad Browser left the image 2026-12-11
V=(virsh -q -c qemu:///system)
TMPX=""                                  # the transient domain's file while a start runs
trap '[[ -n $TMPX ]] && rm -f -- "$TMPX"' EXIT

say() { printf 'browsevm-ctl: %s\n' "$*"; }
die() { printf 'browsevm-ctl: %s\n' "$*" >&2; exit 1; }

state() { "${V[@]}" domstate "$DOM" 2>/dev/null || echo gone; }

net_active() { [[ $("${V[@]}" net-info "$NET" 2>/dev/null | sed -n 's/^Active: *//p') == yes ]]; }

selinux_on() { command -v selinuxenabled >/dev/null && selinuxenabled; }

# another running domain on the network (a base image build): the network stays up
net_used_by_others() {
  local d
  while read -r d; do
    [[ -n $d && $d != "$DOM" ]] || continue
    "${V[@]}" domiflist "$d" 2>/dev/null |
      awk -v n="$NET" '$2 == "network" && $3 == n { f = 1 } END { exit !f }' && return 0
  done < <("${V[@]}" list --name 2>/dev/null)
  return 1
}

view_gid() {
  local user
  [[ -f $VIEW_USER_FILE ]] || die "$VIEW_USER_FILE missing: browsevm.sh install"
  read -r user < "$VIEW_USER_FILE" || true
  [[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "$VIEW_USER_FILE: not a user name"
  id -g "$user" 2>/dev/null || die "$VIEW_USER_FILE: no such user"
}

# the base image while no VM runs: root 0600, the file context of its directory
# (virt_image_t). libvirt gives a backing file to QEMU's user for the run (read-only by
# its label) and does not take it back at stop.
base_at_rest() {
  [[ -f $BASE ]] || return 0
  chown root:root "$BASE" && chmod 0600 "$BASE"
  if selinux_on; then restorecon -F "$BASE" 2>/dev/null || true; fi
}

# sock_give <gid> <MCS level or "">: the socket through one fd opened without following
# a link. The directory is qemu's: QEMU could swap the socket for a link to any file
# between a test and a chgrp / chmod by path, and root would change that file. The fd is
# checked (a socket, owner qemu), then group, mode and level are set through
# /proc/self/fd/N (an O_PATH fd has no fchmod). Level not set: a warning, as before.
sock_give() {
  python3 -I - "$SOCK" "$QEMU_USER" "$1" "$2" <<'PY'
import os, pwd, stat, sys
path, owner, gid, level = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
try:
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
except OSError as e:
    sys.exit(f"browsevm-ctl: {path}: {e.strerror}")
p = f"/proc/self/fd/{fd}"
try:
    st = os.fstat(fd)
    if not stat.S_ISSOCK(st.st_mode):
        sys.exit(f"browsevm-ctl: {path}: not a socket, left as it is")
    if st.st_uid != pwd.getpwnam(owner).pw_uid:
        sys.exit(f"browsevm-ctl: {path}: owner uid {st.st_uid}, not {owner}: left as it is")
    os.chown(p, -1, gid)
    os.chmod(p, 0o660)
except (OSError, KeyError) as e:
    sys.exit(f"browsevm-ctl: {path}: {e}")
if level:
    try:
        ctx = os.getxattr(p, "security.selinux").rstrip(b"\0").decode("ascii")
        u, r, t, _ = ctx.split(":", 3)
        os.setxattr(p, "security.selinux", f"{u}:{r}:{t}:{level}".encode("ascii"))
    except (OSError, ValueError) as e:
        print(f"browsevm-ctl: warning: MCS pair {level} not set on {path}: {e}")
PY
}

# the socket is made by QEMU (owner qemu): group = the viewing user's own group, 0660.
# Nobody else gets past the directory (0750). Directory and socket then get the MCS pair
# of this VM, like its disk: the QEMU process of another VM (same Unix user, other pair)
# cannot reach this VM's screen and keyboard. /run is root's: QEMU owns the directory
# but cannot replace it, so chcon by path is fine there.
hand_over() {
  local gid=$1 i label level=""
  for ((i = 0; i < SOCK_WAIT; i++)); do
    [[ -S $SOCK ]] && break
    sleep 0.5
  done
  [[ -S $SOCK ]] || return 1
  if selinux_on; then
    label=$("${V[@]}" dominfo "$DOM" 2>/dev/null | awk '/^Security label:/ { print $3 }')
    level=${label#*:*:*:}
    if [[ $level =~ ^s0:c[0-9]+,c[0-9]+$ ]]; then
      chcon -l "$level" "$RUN" || say "warning: MCS pair $level not set on $RUN"
    else
      say "warning: no MCS pair in the domain's label '$label': $RUN stays s0"
      level=""
    fi
  fi
  sock_give "$gid" "$level"
}

# the VM's disk lives here: RAM only, a directory of the image type so QEMU may enter it
# (the overlay itself gets the VM's own label from libvirt)
disk_up() {
  local opts="size=$RUN_SIZE,mode=0711,nosuid,nodev,noexec"
  disk_down || return 1
  install -d -m 0711 -o root -g root "$RUNDISK" || return 1
  if selinux_on; then opts+=",rootcontext=system_u:object_r:virt_image_t:s0"; fi
  mount -t tmpfs -o "$opts" browsevm-run "$RUNDISK"
}

disk_down() {
  if mountpoint -q "$RUNDISK"; then
    umount "$RUNDISK" || { say "warning: $RUNDISK is busy, not unmounted"; return 1; }
  fi
  return 0
}

down() {
  if net_active && ! net_used_by_others; then
    "${V[@]}" net-destroy "$NET" >/dev/null && say "network $NET stopped"
  fi
  rm -rf -- "$RUN"
  disk_down
  base_at_rest
}

# make_xml <browser> <source xml> <out>: the source with the browser in its OEM string.
# The source is opened once and checked through that fd (a regular file, root's, not
# writable by group / others), then read from the same fd: no path swap in between.
make_xml() {
  local b=$1 src=$2 out=$3 st
  [[ $src == /* && ! -L $src ]] || { say "$src: not an absolute path to a file"; return 1; }
  exec 6< "$src" || { say "$src: cannot open"; return 1; }
  st=$(stat -L -c '%u %a %F' /proc/self/fd/6 2>/dev/null)
  if [[ ! $st =~ ^$XML_UID\ [0-7]*[0145][0145]\ regular ]]; then
    exec 6<&-; say "$src: not a regular file of root's, unwritable by others ($st)"; return 1
  fi
  sed "s|<entry>browsevm-browser [a-z]*</entry>|<entry>browsevm-browser $b</entry>|" <&6 > "$out"
  exec 6<&-
  grep "<entry>browsevm-browser $b</entry>" "$out" >/dev/null ||
    { say "$src has no browser entry: browsevm.sh install"; return 1; }
}

running_browser() {
  "${V[@]}" dumpxml "$DOM" 2>/dev/null | sed -n 's|.*<entry>browsevm-browser \([a-z]*\)</entry>.*|\1|p' | head -n 1
}

cmd_start() {
  local b=${1:-} src=${2:-$XML} gid st x ok=0
  for x in "${BROWSERS[@]}"; do [[ $b == "$x" ]] && ok=1; done
  ((ok)) || die "usage: browsevm-ctl start <${BROWSERS[*]}>"
  gid=$(view_gid) || exit 1
  id "$QEMU_USER" >/dev/null 2>&1 || die "no user $QEMU_USER"
  st=$(state)
  case $st in
    running)    [[ $(running_browser) == "$b" ]] || die "running with $(running_browser): stop it first"
                hand_over "$gid" || die "running, but no socket $SOCK (stop it first)"
                say "already running"; return 0 ;;
    gone)       ;;
    "shut off") die "a persistent definition of $DOM exists (an older install): browsevm.sh install removes it" ;;
    *)          die "domain state '$st': stop it first" ;;
  esac
  [[ -f $src ]] || die "$src missing: browsevm.sh install"
  [[ -f $BASE ]] || die "$BASE missing: browsevm.sh build"
  # a build replaces the base while it runs: never start on a half-written image
  exec 7>> "$BUILD_LOCK" || die "cannot open $BUILD_LOCK"
  flock -n -s 7 || die "the base image is being rebuilt (browsevm.sh build / update): try again later"
  x=$(mktemp) || die "mktemp failed"
  TMPX=$x
  make_xml "$b" "$src" "$x" || die "could not make the domain with the browser ($b)"

  # a new empty overlay in a new tmpfs: the VM's only writable disk. A leftover tmpfs
  # (the VM died without a stop) is unmounted first.
  base_at_rest
  disk_up || die "could not mount a tmpfs on $RUNDISK"
  ( umask 077; qemu-img create -q -f qcow2 -F qcow2 -b "$BASE" "$RUNIMG" ) ||
    { disk_down; die "qemu-img could not create $RUNIMG"; }

  if ! net_active; then
    "${V[@]}" net-start "$NET" >/dev/null || { down; die "network $NET did not start"; }
    say "network $NET started"
  fi

  # QEMU makes the SPICE socket here itself: a directory of its own user, with a type
  # svirt_t may create sockets in. Group = the viewing user (search only).
  rm -rf -- "$RUN"
  install -d -m 0750 -o "$QEMU_USER" -g "$gid" "$RUN" || { down; die "could not create $RUN"; }
  if selinux_on; then
    chcon -t "$SOCK_TYPE" "$RUN" || { down; die "chcon $SOCK_TYPE $RUN failed"; }
  fi

  if ! "${V[@]}" create --validate "$x" >/dev/null; then
    down
    die "virsh create failed (journalctl -u virtqemud, /var/log/libvirt/qemu/$DOM.log)"
  fi
  rm -f -- "$x"
  TMPX=""
  if ! hand_over "$gid"; then
    "${V[@]}" destroy "$DOM" >/dev/null 2>&1
    down
    die "no SPICE socket $SOCK after $((SOCK_WAIT / 2)) s"
  fi
  say "started with $b (new overlay in RAM), socket $SOCK"
}

cmd_stop() {
  local st i
  st=$(state)
  if [[ $st != "shut off" && $st != gone ]]; then
    "${V[@]}" shutdown "$DOM" >/dev/null 2>&1
    for ((i = 0; i < STOP_SECS; i++)); do
      st=$(state)
      [[ $st == "shut off" || $st == gone ]] && break
      sleep 1
    done
    st=$(state)
    if [[ $st != "shut off" && $st != gone ]]; then
      "${V[@]}" destroy "$DOM" >/dev/null 2>&1
      say "no shutdown in $STOP_SECS s: destroyed"
    fi
    st=$(state)
    # still alive: its disk and its base are left alone
    [[ $st == "shut off" || $st == gone ]] || die "domain is still '$st': not cleaned up"
  fi
  down
  say "stopped (overlay gone with its tmpfs)"
}

[[ $EUID -eq 0 ]] || die "run as root (by browsevm@<browser>.service)"
case "${1:-}" in
  start) cmd_start "${2:-}" "${3:-}" ;;
  stop)  cmd_stop ;;
  *)     echo "usage: browsevm-ctl start <${BROWSERS[*]}> [<domain xml>] | stop" >&2; exit 2 ;;
esac

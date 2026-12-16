#!/usr/bin/env bash
#
# logseal-check - the weekly check of the log seals, with the offline drive.
#
#   sudo logseal-check
#
# Run it on a text console, best right after a fresh boot: the first key (K_0) on the
# drive is read on this machine, so this machine should be in a known good state then.
#
# What it does, step by step:
#   1. asks you to plug the drive in; only a USB disk that appears NOW counts (a disk that
#      was there before is never touched)
#   2. where USBGuard blocks USB storage, usb-allow-storage allows the drive until it is
#      unplugged (it asks y/N itself)
#   3. mounts the one file system labelled LOGSEAL on that disk, for root only (nosuid,
#      nodev, noexec), at /run/logseal-drive
#   4. logseal verify: every seal against K_0, the checkpoints on the drive, every sealed
#      log part against the logs now; then a checkpoint (the newest seal is written to the
#      drive: a seal removed later, up to this one, shows next time)
#   5. unmounts the drive (also after Ctrl+C or an error): unplug it then and keep it away
#      from this machine
#   6. writes the date and the result to /var/lib/logseal-check/last (readable by all, so
#      a status tool can remind you when a week has passed)
#
# Why every week: CIS Controls v8.1 safeguard 8.11 (review audit logs weekly or more
# often), and every checkpoint shortens the time in which removed seals stay unseen.
# The drive: the one `logseal init` wrote K_0 to. This tool knows it by its label LOGSEAL;
# give it that label once (ext4: e2label <partition> LOGSEAL; FAT: fatlabel).
#
# Installed by harden-workstation.sh (logseal section) to /usr/local/sbin, root owned.
# Exit 0 = all seals check out, 1 = logseal found a problem (see its lines),
# 2 = error, nothing checked.
set -uo pipefail
export LC_ALL=C

LOGSEAL=/usr/local/sbin/logseal
ALLOW=/usr/local/sbin/usb-allow-storage
LABEL=LOGSEAL
MNT=/run/logseal-drive
LAST_DIR=/var/lib/logseal-check
WAIT=30                    # seconds for the drive to show up

log()  { printf '\e[32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[33m[!]\e[0m %s\n' "$*" >&2; }
die()  { printf '\e[31m[x]\e[0m %s\n' "$1" >&2; exit "${2:-2}"; }

# the drive never stays mounted: on every exit, Ctrl+C included
mounted=0
cleanup() {
  if (( mounted )); then
    sync
    if umount "$MNT"; then
      mounted=0
      log "drive unmounted: unplug it now and keep it away from this machine"
    else
      warn "the drive is still mounted: sudo umount $MNT, then unplug it"
    fi
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# a text console (Ctrl+Alt+F3)? sudo with use_pty (sudoers) runs this tool on a new pseudo
# terminal, so `tty` never says /dev/ttyN: ask the sudo processes above it ($1 = the parent)
# which terminal they came from
on_text_console() {
  local pid=$1 comm t n
  [[ $(tty 2>/dev/null) == /dev/tty[0-9]* ]] && return 0
  for (( n = 0; n < 8; n++ )); do
    comm=$(ps -o comm= -p "$pid" 2>/dev/null) || return 1
    [[ ${comm// /} == sudo ]] || return 1
    t=$(ps -o tty= -p "$pid" 2>/dev/null)
    [[ ${t// /} == tty[0-9]* ]] && return 0
    pid=$(ps -o ppid= -p "$pid" 2>/dev/null) || return 1
    pid=${pid// /}
    [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1
  done
  return 1
}

# USB disks now, one name per line (sdb), sorted
usb_disks() { lsblk -dn -o NAME,TRAN 2>/dev/null | awk '$2 == "usb" { print $1 }' | sort; }

# $1 disk name: the devices on it (the disk, its partitions) with the label LOGSEAL
labelled() {
  local d l
  while read -r d; do
    [[ -b $d ]] || continue
    l=$(blkid -p -s LABEL -o value "$d" 2>/dev/null) || continue
    [[ $l == "$LABEL" ]] && printf '%s\n' "$d"
  done < <(lsblk -lnp -o NAME "/dev/$1" 2>/dev/null)
  return 0
}

# the result of the check before: date, days ago, result
last_check() {
  local t="" r="" s
  if [[ ! -f $LAST_DIR/last ]]; then
    log "last check: none yet"
    return 0
  fi
  read -r t r < "$LAST_DIR/last" || true
  if s=$(date -d "$t" +%s 2>/dev/null); then
    log "last check: ${t%%T*} ($(( ($(date +%s) - s) / 86400 )) days ago), ${r:-?}"
  else
    warn "last check: unreadable ($LAST_DIR/last)"
  fi
}

# $1 ok | problem: one line, written whole (a new file moved in place)
record() {
  local tmp
  install -d -m 0755 -o root -g root "$LAST_DIR" || { warn "cannot write $LAST_DIR"; return 0; }
  tmp=$(mktemp "$LAST_DIR/.last.XXXXXX") || { warn "cannot write $LAST_DIR"; return 0; }
  if printf '%s %s\n' "$(date -Iseconds)" "$1" > "$tmp" && chmod 0644 "$tmp" &&
     mv -f "$tmp" "$LAST_DIR/last"; then
    return 0
  fi
  rm -f "$tmp"
  warn "cannot write $LAST_DIR/last"
}

main() {
  local before new disk="" dev fstype opts st rc n
  local -a found
  [[ $EUID -eq 0 ]] || die "run with sudo"
  (( $# == 0 )) || die "usage: sudo logseal-check (no arguments)"
  [[ -x $LOGSEAL ]] || die "$LOGSEAL missing: sudo ./harden-workstation.sh logseal"
  on_text_console "$PPID" || warn "not a text console: better on one (Ctrl+Alt+F3), after a fresh boot"

  # 0. the seals on this machine, the check before
  st=$("$LOGSEAL" status 2>&1); rc=$?
  printf '%s\n' "$st" | sed 's/^/    /'
  (( rc != 3 )) || die "no seal chain here yet: logseal init first (README, logseal)"
  (( rc == 0 )) || warn "the last seal is old: is logseal.timer running? (systemctl status logseal.timer)"
  last_check
  if mountpoint -q "$MNT"; then die "$MNT is in use: sudo umount $MNT, then run this again"; fi

  # 1. only a disk that appears now counts
  before=$(usb_disks)
  mapfile -t found <<< "$before"
  for disk in "${found[@]}"; do
    [[ -n $disk && -n $(labelled "$disk") ]] && die "the drive is plugged in already: unplug it, then run this again"
  done
  disk=""
  while read -r -t 0.2 -n 1000 _ < /dev/tty; do :; done    # keys typed before do not count
  read -r -p "plug the drive in now, directly (no hub), then press Enter (Ctrl+C = stop) " _ < /dev/tty ||
    die "no answer: nothing done"

  # 2. USBGuard: allow it until it is unplugged
  if [[ -x $ALLOW ]] && systemctl is-active -q usbguard.service; then
    "$ALLOW" < /dev/tty || warn "usb-allow-storage allowed nothing (looking for the drive anyway)"
  fi
  for (( n = 0; n < WAIT; n++ )); do
    new=$(comm -13 <(printf '%s\n' "$before") <(usb_disks) | grep -v '^$')
    if [[ -n $new ]]; then
      (( $(wc -l <<< "$new") == 1 )) || die "more than one new USB disk: plug in only the drive"
      disk=$new
      break
    fi
    sleep 1
  done
  [[ -n $disk ]] || die "no new USB disk in $WAIT s: unplug it, then run this again"
  [[ $disk =~ ^sd[a-z]+$ ]] || die "unexpected disk name: $disk"
  udevadm settle 2>/dev/null || true

  # 3. the one file system labelled LOGSEAL, mounted for root only
  mapfile -t found < <(labelled "$disk")
  if (( ${#found[@]} == 0 )); then
    lsblk -o NAME,SIZE,FSTYPE,LABEL "/dev/$disk" 2>/dev/null | sed 's/^/    /'
    die "no file system labelled $LABEL on /dev/$disk (how to label it: the top of this tool)"
  fi
  (( ${#found[@]} == 1 )) || die "${#found[@]} file systems labelled $LABEL on /dev/$disk"
  dev=${found[0]}
  [[ -z $(findmnt -rn -S "$dev" -o TARGET 2>/dev/null) ]] ||
    die "$dev is mounted already (the desktop?): unmount it there first"
  fstype=$(blkid -p -s TYPE -o value "$dev" 2>/dev/null)
  opts=nosuid,nodev,noexec
  case $fstype in
    ext2|ext3|ext4|xfs|btrfs|f2fs) ;;
    vfat|exfat) opts+=",uid=0,gid=0,umask=077" ;;     # FAT keeps no owner: root only by mount
    *) die "$dev: file system '${fstype:-?}' not handled here" ;;
  esac
  install -d -m 0700 -o root -g root "$MNT" || die "cannot make $MNT"
  mount -t "$fstype" -o "$opts" "$dev" "$MNT" || die "mount $dev failed"
  mounted=1
  log "drive mounted for root only: $(findmnt -n -o SOURCE,FSTYPE,OPTIONS "$MNT" | cut -c1-120)"
  [[ -d $MNT/logseal ]] || die "no logseal folder on this drive: is it the one logseal init used?"

  # 4. verify every seal and sealed part, then a checkpoint (logseal verify does both)
  log "logseal verify: the whole chain and every sealed part (a few minutes)"
  "$LOGSEAL" verify "$MNT"; rc=$?
  case $rc in
    0) record ok
       log "all seals check out. Next check: $(date -d '+7 days' +%F)" ;;
    1) record problem
       warn "logseal found a problem (the PROBLEM lines above): keep the drive as it is, do not run init" ;;
    *) die "logseal verify failed (exit $rc): nothing checked" ;;
  esac
  # 5. the EXIT trap unmounts
  return "$rc"
}

main "$@"
exit $?

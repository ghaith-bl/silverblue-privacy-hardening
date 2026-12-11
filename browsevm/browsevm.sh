#!/usr/bin/env bash
#
# browsevm.sh - throwaway browsing VM (docs/browsevm.md)
#
#   sudo browsevm/browsevm.sh build [--force] [--iso <netinst.iso>]
#                                        unattended install of the base image
#   sudo browsevm/browsevm.sh update [--iso <netinst.iso>] [--if-older <days>] [--if-newer]
#                                        new base image, the old one kept if it fails
#   sudo browsevm/browsevm.sh newest     the repositories' newest browsers vs the base
#   sudo DAILY_USER=<daily user> browsevm/browsevm.sh install
#                                        domain, units, polkit rule, launchers, update timer
#   sudo browsevm/browsevm.sh report [brave]
#                                        one start with a serial port: the kiosk's own state
#
# build: Fedora minimal + cage + Brave from browsevm.ks, network "browse" (section
# browsevm). Brave comes from Brave's own rpm repository, added in the kickstart's %post
# the way Brave documents it (repo file, signature checked by dnf against a key whose
# fingerprint is pinned in the kickstart: a key not pinned = Brave not installed = build
# not good), with managed policies and its filter lists (Local State, baked in). Mullvad
# Browser was the second browser until 2026-12-11 (removed: smaller image, shorter build).
# The base image is never booted for browsing: the VM runs on a throwaway
# overlay.
# --iso: installer (kernel, initrd, stage2) from a local Fedora Everything netinst ISO
# (needs xorriso), packages still from the mirrors. Without it: all from the network tree.
# Output: the install's serial console logged by virtlogd to
# /var/log/libvirt/qemu/browsevm-build-*.serial.log, a progress line every 20 s (minutes,
# disk size, last installer line), the BROWSEVM: lines at the end.
# A download speed probe runs first: under BROWSEVM_MIN_KBPS (default 200 KB/s) the build
# stops (it would take many hours); BROWSEVM_MIN_KBPS=0 builds anyway.
#
# update: build with --force from the newest kept netinst ISO, under a lock (the VM
# cannot start meanwhile); good = the install finished with Brave, not older than in
# the base before (browsevm-version.py older): the old base deleted,
# versions old -> new printed, $INFO written. Not good: the old base back.
# --if-older N: nothing to do while the base is younger than N days, unless --if-newer
# and a repository has a newer browser than the base (browsevm-version.py newest, two
# small https reads of each repository's metadata through the tunnel; a failed check
# only warns). Once a build is due, the update holds the build lock to its end: another
# update or build running = nothing to do now. VM running: nothing to do, $PENDING set:
# browsevm@.service starts the update again when the VM's window closes. Run by
# browsevm-update.timer (10 min after boot, every 6 h) with --if-older 7 --if-newer.
# newest: that check alone, printed (0 = same, 1 = newer, 2 = check failed).
# browsevm-version.py runs as nobody (setpriv, no capabilities, no new privileges), read
# from stdin: it needs no file access, it only reads the network.
#
# install: writes /etc/browsevm/domain.xml from domain.xml (disk = an overlay on the base
# image that browsevm-ctl makes at start and deletes at stop, the base read-only for the
# VM; SPICE on a unix socket, no clipboard / USB / shares / agent; pinned to the host CPUs
# without an SMT sibling). libvirt keeps no definition: every start is a transient domain
# made from that file (an older install's persistent "browsevm" is removed). Installs
# browsevm-ctl (root, run by browsevm@<browser>.service only), browsevm@.service (never
# enabled), a polkit rule (DAILY_USER may start / stop browsevm@brave, nothing else),
# /usr/local/bin/browsevm (start + remote-viewer + stop when the window closes) and its
# desktop entry (the old Mullvad Browser entry removed), the viewer's Wayland relay
# (beta), the viewer's own restricted sound socket (browsevm-pulse.conf as a pipewire-pulse drop-in) and a
# root-owned copy of this script + the kickstart in $LIB, browsevm-update.timer
# (enabled). The daily user gets no libvirt access. Run again after a change here; the
# VM must be off.
#
# report: nobody can log in to the VM (no shell, no ssh, no agent). The image has a small
# unit that writes the kiosk's state (cage, the browser, its security level, the script
# test page, SELinux, consoles, network, errors) to the first serial port; the browsing
# domain has none, so nothing is ever sent.
# report starts the VM once (browsevm-ctl, transient) from a copy of the domain with a
# serial port logged by virtlogd, prints what the guest wrote and stops it.
# BROWSEVM_REPORT_SHOT=<file> also saves a screenshot before the stop.
# BROWSEVM_REPORT_PROBE="<ip>:<port> ..." also hands the guest probe targets (SMBIOS OEM
# string of this one start): it tries TCP to each (none may open), then 30 rounds of
# internet checks with their start time (for a Mullvad disconnect meanwhile).
#
set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FEDORA="${BROWSEVM_FEDORA:-45}"
BASE=/var/lib/libvirt/images/browsevm-base.qcow2
NEW=/var/lib/libvirt/images/browsevm-base.new.qcow2   # a build writes here, never into $BASE
RUNIMG=/var/lib/libvirt/browsevm-run/browsevm-run.qcow2   # the VM's disk, on a tmpfs (same paths in browsevm-ctl.sh)
BUILD=browsevm-build
DOM=browsevm
NET=browse
SOCK=/run/browsevm/spice.sock    # same path in browsevm-ctl.sh and browsevm-view.sh
ETC=/etc/browsevm                # network.xml (section browsevm), domain.xml, view-user
LOGDIR=/var/log/libvirt/qemu     # virtlogd writes here (virt_log_t); QEMU never opens it
MIN_KBPS="${BROWSEVM_MIN_KBPS:-200}"
BRAVE_REPO=https://brave-browser-rpm-release.s3.brave.com/brave-browser.repo   # same URL in browsevm.ks
BUILD_LOCK=/run/browsevm-build.lock   # held by build / update; browsevm-ctl / the launcher wait for it
PENDING=/run/browsevm-update-pending  # an update was due while the VM ran (browsevm@.service: ExecStopPost)
LIB=/usr/local/lib/browsevm           # root-owned: copy run by browsevm-update.service, viewer relay
CTL=/usr/local/sbin/browsevm-ctl      # installed copy of browsevm-ctl.sh (start / stop)
INFO=/var/lib/browsevm/base.info      # date + browser versions of the last good build
CHECKF=/var/lib/browsevm/check.info   # the last browser version check (the launcher warns from it)
PULSE_DIR=/etc/pipewire/pipewire-pulse.conf.d   # the viewer's restricted sound socket (browsevm-pulse.conf)
VERSION_PY=$HERE/browsevm-version.py  # repositories' newest / older than before (as nobody)
IMGDIR=/var/lib/libvirt/images        # base image, kept netinst ISO
UNITS=(browsevm@brave.service)
SYSCPU=${BROWSEVM_SYSCPU:-/sys/devices/system/cpu}   # CPU topology (tests point it elsewhere)
V=(virsh -q -c qemu:///system)
TMPD=""
VT_OUT=""        # the last version_tool output (record_check keeps its browser lines)
trap '[[ -n $TMPD ]] && rm -rf "$TMPD"' EXIT

ok()   { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
# guest text (serial console, virt-install) to the terminal: printable ASCII, tab and
# newline only. A guest could send terminal escapes to the admin's console.
plain() { LC_ALL=C tr -d '\r' | LC_ALL=C tr -cd '\11\12\40-\176'; }

cmd_build() {
  local force=0 keep=0 iso="" url tmp log started_net=0 state c probe kbps host mb
  local location label vi rc t0 size last extra
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --force) force=1 ;;
      --keep-new) keep=1 ;;          # update: it checks the new image, then swaps it in
      --iso)   iso=${2:-}; shift ;;
      *)       die "unknown option: $1" ;;
    esac
    shift
  done
  [[ $EUID -eq 0 ]] || die "run with sudo"
  [[ $FEDORA =~ ^[0-9]{2}$ ]] || die "BROWSEVM_FEDORA must be a release number (e.g. 45)"
  [[ $MIN_KBPS =~ ^[0-9]+$ ]] || die "BROWSEVM_MIN_KBPS must be a number (KB/s)"
  for c in virt-install virsh curl; do
    command -v "$c" >/dev/null || die "$c missing"
  done
  "${V[@]}" net-info "$NET" >/dev/null 2>&1 || die "network $NET missing: sudo ./harden-workstation.sh browsevm"
  if [[ -n $iso ]]; then
    [[ -f $iso && $iso == *.iso ]] || die "--iso: no such .iso file: $iso"
    command -v xorriso >/dev/null || die "--iso needs xorriso (virt-install reads the kernel from the ISO with it)"
    label=$(blkid -o value -s LABEL "$iso" 2>/dev/null || true)
    [[ $label =~ ^[A-Za-z0-9._-]{1,32}$ ]] || die "--iso: no usable volume label in $iso ('$label')"
  fi
  if [[ -e $BASE ]] && ((!force)); then die "$BASE exists (--force rebuilds, the old one -> $BASE.old)"; fi
  # an update took the lock already (BUILD_LOCKED: this build runs in its subshell, fd 8
  # is that lock; opening the file again would be a second lock against the first)
  if [[ ${BUILD_LOCKED:-0} != 1 ]]; then
    exec 8>> "$BUILD_LOCK" || die "cannot open $BUILD_LOCK"
    flock -n 8 || die "another build / update runs"
  fi
  # we hold the lock, so no build runs: a build domain or a new image still there is what
  # an interrupted build left (power off, shutdown, kill). $BASE was never touched by it
  if "${V[@]}" dominfo "$BUILD" >/dev/null 2>&1; then
    "${V[@]}" destroy "$BUILD" >/dev/null 2>&1 || true
    "${V[@]}" undefine "$BUILD" >/dev/null 2>&1 || die "an old $BUILD domain cannot be removed: sudo virsh undefine $BUILD"
    warn "removed the $BUILD domain an interrupted build left (the base was not touched)"
  fi
  if [[ -e $NEW ]]; then rm -f "$NEW"; warn "removed $NEW of an interrupted build"; fi
  if vm_active; then
    die "the VM is running: close its window (or: sudo systemctl stop ${UNITS[*]})"
  fi
  c=$(domains_using_base)
  if [[ -n $c ]]; then
    die "domain(s) using $BASE: $c (running: stop it; an old definition with the base as its disk: sudo virsh undefine <name>, then browsevm.sh install after the build)"
  fi

  # nothing is touched before the network answers (a VPN that just reconnected needs a
  # moment: 6 tries, 10 s apart)
  url="https://download.fedoraproject.org/pub/fedora/linux/releases/$FEDORA/Everything/x86_64/os/"
  for c in 1 2 3 4 5 6; do
    if curl -fsSL --max-time 30 -o /dev/null "$url.treeinfo"; then c=ok; break; fi
    warn "install tree not reachable yet (try $c of 6)"
    sleep 10
  done
  [[ $c == ok ]] || die "Fedora $FEDORA install tree not reachable: $url"
  ok "install tree: Fedora $FEDORA"

  # speed probe: the install pulls about 0.9 GB with the kept ISO (packages: admin 129
  # 792 MiB, Brave's lists, metadata), about 1.7 GB without it (+ initrd and installer
  # image) through Mullvad; a slow mirror / relay turns that into hours with a silent screen
  probe=$(curl -fsSL --max-time 40 -o /dev/null -w '%{speed_download} %{url_effective}' \
          "${url}images/pxeboot/vmlinuz" 2>/dev/null || true)
  kbps=${probe%% *}
  kbps=${kbps%%.*}
  [[ $kbps =~ ^[0-9]+$ ]] || kbps=0
  kbps=$(( kbps / 1024 ))
  host=$(sed -E 's|^[^ ]* https?://([^/]+)/.*|\1|' <<<"$probe")
  mb=1700
  [[ -n $iso ]] && mb=900
  ok "speed probe: ${kbps} KB/s from ${host:-?} (about $(( kbps > 0 ? mb * 1024 / kbps / 60 : 0 )) min for $mb MB)"
  if (( kbps < MIN_KBPS )); then
    die "too slow (< $MIN_KBPS KB/s): try another VPN relay, then rerun; BROWSEVM_MIN_KBPS=0 builds anyway"
  fi

  tmp=$(mktemp -d)
  TMPD=$tmp

  # the browser's repository must answer before 10 minutes of install are spent
  curl -fsSL --max-time 30 -o /dev/null "$BRAVE_REPO" || die "Brave's rpm repository not reachable: $BRAVE_REPO"
  ok "Brave rpm repository reachable"

  # kickstart: only the release is filled in (injected into the installer's initrd)
  sed "s|@FEDORA@|$FEDORA|g" "$HERE/browsevm.ks" > "$tmp/browsevm.ks"
  if grep '@[A-Z_0-9]*@' "$tmp/browsevm.ks" >/dev/null; then die "browsevm.ks: a field was not filled"; fi
  ok "kickstart written"

  if [[ $("${V[@]}" net-info "$NET" | sed -n 's/^Active: *//p') != yes ]]; then
    "${V[@]}" net-start "$NET" >/dev/null && started_net=1 && ok "network $NET started for the install"
  fi
  log="$LOGDIR/$BUILD-$(date +%Y%m%d-%H%M%S).serial.log"
  printf '%s\n' "$log" > /run/browsevm-last-build
  location=$url
  extra="inst.ks=file:/browsevm.ks inst.text console=ttyS0"
  if [[ -n $iso ]]; then
    location=$iso
    extra="$extra inst.stage2=hd:LABEL=$label"
    ok "installer from $iso (label $label), packages from the mirrors"
  fi

  ok "installing (unattended) - serial log: $log"
  ok "progress every 20 s: minutes, disk MB, last installer line (Ctrl+C stops the build)"
  virt-install --connect qemu:///system --name "$BUILD" \
      --osinfo detect=on,require=off \
      --machine q35 \
      --memory 4096 --vcpus 2 \
      --disk "path=$NEW,size=12,format=qcow2,bus=virtio" \
      --network "network=$NET,model=virtio" \
      --location "$location" \
      --initrd-inject "$tmp/browsevm.ks" \
      --extra-args "$extra" \
      --graphics none --serial "pty,log.file=$log,log.append=off" \
      --noautoconsole --noreboot --wait 300 >"$tmp/virt-install.out" 2>&1 &
  vi=$!
  trap 'kill "$vi" 2>/dev/null; "${V[@]}" destroy "$BUILD" >/dev/null 2>&1
        "${V[@]}" undefine "$BUILD" >/dev/null 2>&1; rm -f "$NEW"; exit 130' INT TERM
  t0=$SECONDS
  while kill -0 "$vi" 2>/dev/null; do
    sleep "${BROWSEVM_PROGRESS_SECS:-20}"
    size=$(du -m "$NEW" 2>/dev/null | cut -f1 || true)
    last=$(tail -c 6000 "$log" 2>/dev/null | tr '\r' '\n' | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' |
           plain | LC_ALL=C grep -a '[[:alnum:]]' | tail -n 1 | cut -c1-100 || true)
    [[ -n $last ]] || last="(virt-install) $(tr '\r' '\n' < "$tmp/virt-install.out" | plain |
                            LC_ALL=C grep -a '[[:alnum:]]' | tail -n 1 | cut -c1-90 || true)"
    printf '  %3d min  disk %5s MB  %s\n' $(( (SECONDS - t0) / 60 )) "${size:-0}" "$last"
  done
  if wait "$vi"; then rc=0; else rc=$?; fi
  trap - INT TERM
  if ((rc != 0)); then
    warn "virt-install failed or timed out (rc $rc):"
    tail -n 8 "$tmp/virt-install.out" 2>/dev/null | plain || true
    warn "last lines of $log:"
    tail -n 25 "$log" 2>/dev/null | plain || true
    "${V[@]}" destroy "$BUILD" >/dev/null 2>&1 || true
    "${V[@]}" undefine "$BUILD" >/dev/null 2>&1 || true
    ((started_net)) && "${V[@]}" net-destroy "$NET" >/dev/null 2>&1
    die "build failed: $BASE not touched (the new disk stays at $NEW for a look; the next build removes it)"
  fi

  state=$("${V[@]}" domstate "$BUILD" 2>/dev/null || echo gone)
  [[ $state == "shut off" ]] || warn "domain state after install: $state"
  "${V[@]}" undefine "$BUILD" >/dev/null && ok "build domain removed (disk kept)"
  ((started_net)) && "${V[@]}" net-destroy "$NET" >/dev/null && ok "network $NET stopped again"
  [[ -f $NEW ]] || die "the new image $NEW is gone (removed during the build): $BASE not touched"
  chown root:root "$NEW"
  chmod 0600 "$NEW"

  echo
  echo "-- checks from the install (serial console)"
  grep -a 'BROWSEVM: ' "$log" | plain || warn "no BROWSEVM: lines in $log"
  ((keep)) && return 0
  build_good "$log" || die "build not good: $BASE not touched, the new image stays at $NEW for a look"
  swap_in 1
  ok "base image: $BASE ($(du -h "$BASE" | cut -f1))"
}

# The new image takes the base's place in one rename (same directory): the base is never
# half written, whatever stops a build. $1 = 1: the base before kept as .old (build by
# hand); 0: gone (update)
swap_in() {
  if (( $1 )) && [[ -f $BASE ]]; then mv -f "$BASE" "$BASE.old"; fi
  mv -f "$NEW" "$BASE"
  chown root:root "$BASE"
  chmod 0600 "$BASE"
  restorecon -F "$BASE" 2>/dev/null || true
  if (( ! $1 )); then rm -f "$BASE.old"; fi
}

# host CPUs whose core has no second hardware thread (a hybrid CPU: its efficiency cores;
# SMT off or none: every CPU), as a cpuset "12,13,...". Nothing when fewer than 2: the
# VM is then not pinned
cpus_without_sibling() {
  local f c sib out=()
  for f in "$SYSCPU"/cpu[0-9]*/topology/thread_siblings_list; do
    [[ -r $f ]] || continue
    c=${f%/topology/*}
    c=${c##*/cpu}
    [[ $c =~ ^[0-9]+$ ]] || continue
    if [[ -r $SYSCPU/cpu$c/online && $(< "$SYSCPU/cpu$c/online") != 1 ]]; then continue; fi
    read -r sib < "$f" || continue
    [[ $sib =~ ^[0-9]+$ ]] && out+=("$c")
  done
  (( ${#out[@]} >= 2 )) || return 0
  printf '%s\n' "${out[@]}" | sort -n | paste -sd, -
}

vm_active() {
  local u
  for u in "${UNITS[@]}"; do systemctl is-active --quiet "$u" && return 0; done
  [[ $("${V[@]}" domstate "$DOM" 2>/dev/null) == running ]]
}

# browsevm-version.py <command> <args> as nobody: no capabilities, no new privileges, no
# groups, an empty environment; the program comes on stdin (the root-owned copy, or a
# clone in a home nobody cannot read). Its exit code is returned, its lines printed plain.
version_tool() {
  local rc=0 out
  [[ -f $VERSION_PY ]] || { warn "$VERSION_PY missing"; return 2; }
  out=$(cd / && env -i PATH=/usr/bin:/bin LC_ALL=C \
          setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
                  --inh-caps=-all --bounding-set=-all \
          /usr/bin/python3 -I -B - "$@" < "$VERSION_PY" 2>&1) || rc=$?
  VT_OUT=$(printf '%s\n' "$out" | plain)
  [[ -n $out ]] && printf '%s\n' "$VT_OUT" | sed 's/^/  /'
  return "$rc"
}

# record_check <exit of version_tool newest>: $CHECKF for the launcher, world-readable like
# base.info (the daily user's launcher warns when the VM would start with an old Brave:
# audit L3). Lines: "checked <epoch> same|newer|failed", "last-ok <epoch>" (the last check
# that worked), and each browser's line of the check, only in its expected shape (the
# version text came from a repository's metadata)
record_check() {
  local res now ok_t
  case $1 in 0) res=same ;; 1) res=newer ;; *) res=failed ;; esac
  now=$(date +%s)
  ok_t=$(awk '$1 == "last-ok" && $2 ~ /^[0-9]+$/ { print $2; exit }' "$CHECKF" 2>/dev/null || true)
  [[ $res == failed ]] || ok_t=$now
  install -d -m 0755 "${CHECKF%/*}" || { warn "could not make ${CHECKF%/*}"; return 0; }
  if {
       echo "checked $now $res"
       if [[ -n $ok_t ]]; then echo "last-ok $ok_t"; fi
       printf '%s\n' "${VT_OUT:-}" |
         grep -E '^[a-z][a-z0-9-]*: base (none|[0-9A-Za-z._+~^-]+), repository [0-9A-Za-z._+~^-]+: (newer|same)$' || true
     } > "$CHECKF.new" && chmod 0644 "$CHECKF.new" && mv -f "$CHECKF.new" "$CHECKF"; then
    :
  else
    rm -f "$CHECKF.new"; warn "could not write $CHECKF"
  fi
}

# 0 = a repository has a newer browser than the base (rebuild); 1 = not, or the check
# failed (warned: the weekly rebuild still comes)
newer_out() {
  local rc=0
  version_tool newest "$FEDORA" "$(cat "$INFO" 2>/dev/null || true)" || rc=$?
  record_check "$rc"
  case $rc in
    0) return 1 ;;
    1) return 0 ;;
    *) warn "browser version check failed (exit $rc): no early rebuild, the weekly one stays"
       return 1 ;;
  esac
}

cmd_newest() {
  local rc=0
  [[ $EUID -eq 0 ]] || die "run with sudo"
  [[ -f $INFO ]] || warn "no $INFO yet: every browser counts as newer"
  version_tool newest "$FEDORA" "$(cat "$INFO" 2>/dev/null || true)" || rc=$?
  record_check "$rc"
  case $rc in
    0) ok "the base has the newest browsers" ;;
    1) ok "a newer browser is out: the next check rebuilds (10 min after boot, every 6 h; now: sudo $0 update)" ;;
    *) warn "check failed (exit $rc)" ;;
  esac
  return "$rc"
}

# good build = the install finished, Brave's keys matched the pinned fingerprints
# (browsevm.ks), Brave is in the image and the kiosk's SELinux module is in (without it
# the browser cannot map its own files)
build_good() {
  local log=$1
  [[ -f $log ]] && grep -a 'BROWSEVM: post done' "$log" >/dev/null &&
    grep -a 'BROWSEVM: selinux module browsevm_map installed' "$log" >/dev/null &&
    grep -a 'BROWSEVM: key brave pinned ok' "$log" >/dev/null &&
    grep -a 'BROWSEVM: browser brave-browser-' "$log" >/dev/null
}

cmd_update() {
  local iso="" older="" newer=0 age now built log old_info new_info rc
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --iso)      iso=${2:-}; shift ;;
      --if-older) older=${2:-}; shift ;;
      --if-newer) newer=1 ;;
      *)          die "unknown option: $1" ;;
    esac
    shift
  done
  [[ $EUID -eq 0 ]] || die "run with sudo"
  [[ -z $older || $older =~ ^[0-9]+$ ]] || die "--if-older: a number of days"
  if [[ -n $older && -f $BASE ]]; then
    built=$(awk '$1 == "built" { print $2; exit }' "$INFO" 2>/dev/null || true)
    [[ $built =~ ^[0-9]+$ ]] || built=$(stat -c %Y "$BASE")
    now=$(date +%s)
    age=$(( (now - built) / 86400 ))
    if (( age < older )); then
      if (( newer )) && newer_out; then
        ok "base image is $age days old, a repository has a newer browser: rebuild"
      else
        rm -f "$PENDING"
        ok "base image is $age days old (rebuilt at $older): nothing to do"; return 0
      fi
    else
      ok "base image is $age days old: rebuild"
    fi
  fi
  # from here on the update changes files: it holds the build lock to its end, the build
  # in the subshell below keeps that lock (BUILD_LOCKED). Without it a second update (the
  # timer while a build ran) removed the running build's log pointer and then, failing,
  # its new image (admin 127)
  exec 8>> "$BUILD_LOCK" || die "cannot open $BUILD_LOCK"
  if ! flock -n 8; then
    ok "another build / update runs: nothing to do now"; return 0
  fi
  BUILD_LOCKED=1
  if vm_active; then
    : > "$PENDING"
    warn "the VM is in use: no rebuild now (again when its window closes)"; return 0
  fi
  rm -f "$PENDING"
  if [[ -z $iso ]]; then
    iso=$(ls -t "$IMGDIR"/Fedora-Everything-netinst-x86_64-"$FEDORA"-*.iso 2>/dev/null | head -n 1 || true)
  fi
  [[ -n $iso ]] && ok "installer from the kept ISO $iso" || warn "no kept netinst ISO: installer from the network"
  old_info=$(cat "$INFO" 2>/dev/null || true)
  rm -f /run/browsevm-last-build

  # the build in a subshell: its die ends the subshell, not this function. It writes
  # $NEW only; $BASE changes in one rename below, once the new image is good
  if [[ -n $iso ]]; then
    if ( cmd_build --force --keep-new --iso "$iso" ); then rc=0; else rc=$?; fi
  else
    if ( cmd_build --force --keep-new ); then rc=0; else rc=$?; fi
  fi
  log=$(cat /run/browsevm-last-build 2>/dev/null || true)
  if ((rc == 0)) && build_good "$log"; then
    new_info=$(
      echo "built $(date +%s) $(date -Is)"
      grep -a 'BROWSEVM: browser [a-z-]*-[0-9]' "$log" | plain | sed 's/^.*BROWSEVM: browser /browser /'
      grep -a 'BROWSEVM: release ' "$log" | plain | sed 's/^.*BROWSEVM: release /release /'
    )
    # a browser older than in the base before: a repository (or a mirror) serving an
    # old signed version = a downgrade; the old base stays
    if [[ -n $old_info ]] && ! version_tool older "$old_info" "$new_info"; then
      rc=3
      warn "a browser is older than in the base before (or missing): not taken"
    fi
  fi
  if ((rc == 0)) && build_good "$log" && [[ -f $NEW ]]; then
    swap_in 0
    install -d -m 0755 "${INFO%/*}"
    printf '%s\n' "$new_info" > "$INFO"
    chmod 0644 "$INFO"     # the launcher (daily user) reads the date
    ok "new base image in place (one rename), the old one deleted"
    echo "-- before:"
    if [[ -n $old_info ]]; then printf '%s\n' "$old_info" | grep -v '^built '; else echo "(no $INFO yet)"; fi
    echo "-- now:"
    grep -v '^built ' "$INFO"
    return 0
  fi
  warn "build not good (rc $rc): the base stays as it was"
  rm -f "$NEW"
  die "update failed (serial log: ${log:-none})"
}

# every domain (running or not) whose XML names the base image: a running browsevm (the
# base is its overlay's backing file) or an old definition with the base as its disk
domains_using_base() {
  local d out=""
  while read -r d; do
    [[ -n $d ]] || continue
    if "${V[@]}" dumpxml "$d" 2>/dev/null | grep -F "$BASE" >/dev/null; then out+="$d "; fi
  done < <("${V[@]}" list --all --name 2>/dev/null)
  printf '%s' "${out% }"
}

# root owned copy of a repo file: a root unit / a launcher never runs from a home
put() {   # $1 mode, $2 source, $3 target
  if cmp -s "$2" "$3" && [[ $(stat -c '%a %U %G' "$3") == "${1#0} root root" ]]; then
    ok "$3 up to date"
  else
    install -o root -g root -m "$1" "$2" "$3" || die "could not install $3"
    restorecon -F "$3" 2>/dev/null || true
    ok "installed $3"
  fi
}

cmd_install() {
  local user=${DAILY_USER:-} f st tmp cpus
  [[ $# -eq 0 ]] || die "install takes no option"
  [[ $EUID -eq 0 ]] || die "run with sudo"
  [[ -n $user ]] || die "who may open the VM? sudo DAILY_USER=<daily user> browsevm/browsevm.sh install"
  [[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && id "$user" >/dev/null 2>&1 || die "no such user: $user"
  (( $(id -u "$user") >= 1000 )) || die "$user is a system account"
  for f in wheel libvirt; do
    if id -nG "$user" | tr ' ' '\n' | grep -x "$f" >/dev/null; then
      warn "$user is in group $f: the VM is meant for a user without it"
    fi
  done
  for f in virsh systemctl qemu-img mountpoint; do
    command -v "$f" >/dev/null || die "$f missing"
  done
  for f in domain.xml browsevm-ctl.sh browsevm-view.sh browsevm@.service 60-browsevm.rules \
           browsevm-brave.desktop browsevm-update.service browsevm-update.timer browsevm.ks browsevm.sh \
           browsevm-wlrelay.py browsevm-version.py browsevm-pulse.conf; do
    [[ -f $HERE/$f ]] || die "$HERE/$f missing: run from the repo"
  done
  "${V[@]}" net-info "$NET" >/dev/null 2>&1 || die "network $NET missing: sudo ./harden-workstation.sh browsevm"
  [[ -f $BASE ]] || die "$BASE missing: sudo browsevm/browsevm.sh build"
  st=$("${V[@]}" domstate "$DOM" 2>/dev/null || echo gone)
  [[ $st == gone || $st == "shut off" ]] ||
    die "domain $DOM is '$st': close its window (sudo systemctl stop ${UNITS[*]}), then run again"

  tmp=$(mktemp -d)
  TMPD=$tmp
  install -d -m 0755 "$ETC" /usr/local/share/applications

  # domain: the file libvirt got is kept in $ETC (what to look at, what to define again).
  # CPUs: the VM's vCPUs and QEMU's threads only on cores without an SMT sibling
  # (BROWSEVM_CPUSET=<cpuset> to choose, =none for no pinning)
  cpus=${BROWSEVM_CPUSET:-$(cpus_without_sibling)}
  if [[ -z $cpus || $cpus == none ]]; then
    sed -e "s| cpuset='@CPUSET@'||" -e '/<cputune>/,/<\/cputune>/d' -e 's|@CPUSET@|none|g' \
        "$HERE/domain.xml" > "$tmp/domain.in"
    warn "VM not pinned: no 2 host CPUs without an SMT sibling (or BROWSEVM_CPUSET=none)"
  else
    [[ $cpus =~ ^[0-9]+([,-][0-9]+)*$ ]] || die "BROWSEVM_CPUSET: a cpuset like 12-19 or 4,5,6 (or none)"
    sed "s|@CPUSET@|$cpus|g" "$HERE/domain.xml" > "$tmp/domain.in"
    ok "VM pinned to host CPUs $cpus (no SMT sibling: no hyperthread shared with host programs)"
  fi
  sed -e "s|@RUNIMG@|$RUNIMG|" -e "s|@NET@|$NET|" -e "s|@SOCK@|$SOCK|" "$tmp/domain.in" > "$tmp/domain.xml"
  if grep '@[A-Z]*@' "$tmp/domain.xml" >/dev/null; then die "domain.xml: a field was not filled"; fi
  if command -v virt-xml-validate >/dev/null; then
    virt-xml-validate "$tmp/domain.xml" domain > "$tmp/validate.txt" 2>&1 ||
      { plain < "$tmp/validate.txt" | tail -n 5; die "domain.xml does not validate (libvirt schema): nothing changed"; }
    ok "domain.xml validates (libvirt schema)"
  else
    warn "virt-xml-validate missing: domain.xml is checked at the first start (virsh create --validate)"
  fi
  put 0644 "$tmp/domain.xml" "$ETC/domain.xml"
  # every start: a transient domain from $ETC/domain.xml (browsevm-ctl). A persistent
  # definition (installs before 2026-12-07) was re-defined at every start: removed
  if [[ $st != gone ]]; then
    "${V[@]}" undefine "$DOM" >/dev/null || die "virsh undefine $DOM failed"
    ok "persistent definition of $DOM removed: libvirt keeps none now"
  fi
  ok "domain $DOM: $ETC/domain.xml, a transient domain at every start (disk $RUNIMG = overlay on the base, SPICE socket $SOCK)"

  printf '%s\n' "$user" > "$tmp/view-user"
  put 0644 "$tmp/view-user" "$ETC/view-user"
  put 0755 "$HERE/browsevm-ctl.sh" /usr/local/sbin/browsevm-ctl
  put 0755 "$HERE/browsevm-view.sh" /usr/local/bin/browsevm
  put 0644 "$HERE/browsevm@.service" /etc/systemd/system/browsevm@.service
  if [[ -f /etc/systemd/system/browsevm.service ]]; then
    systemctl stop browsevm.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/browsevm.service && ok "old browsevm.service removed (now browsevm@<browser>)"
  fi
  sed "s|@USER@|$user|" "$HERE/60-browsevm.rules" > "$tmp/60-browsevm.rules"
  put 0644 "$tmp/60-browsevm.rules" /etc/polkit-1/rules.d/60-browsevm.rules
  put 0644 "$HERE/browsevm-brave.desktop" /usr/local/share/applications/browsevm-brave.desktop
  # Mullvad Browser left the image (2026-12-11): its launcher goes too
  if [[ -f /usr/local/share/applications/browsevm.desktop ]]; then
    rm -f /usr/local/share/applications/browsevm.desktop && ok "old launcher 'browsevm Mullvad' removed"
  fi
  # the viewer's sound: an own pipewire-pulse socket with restricted clients (play only,
  # no recording, no modules)
  install -d -m 0755 "$PULSE_DIR"
  put 0644 "$HERE/browsevm-pulse.conf" "$PULSE_DIR/99-browsevm.conf"

  # the daily update runs a root-owned copy, never the repo in a home
  install -d -m 0755 "$LIB"
  put 0755 "$HERE/browsevm.sh" "$LIB/browsevm.sh"
  put 0644 "$HERE/browsevm.ks" "$LIB/browsevm.ks"
  put 0644 "$HERE/browsevm-version.py" "$LIB/browsevm-version.py"
  # the launcher runs it with python3 -I (beta: BROWSEVM_RELAY=0 starts without it)
  put 0644 "$HERE/browsevm-wlrelay.py" "$LIB/browsevm-wlrelay.py"
  put 0644 "$HERE/browsevm-update.service" /etc/systemd/system/browsevm-update.service
  put 0644 "$HERE/browsevm-update.timer" /etc/systemd/system/browsevm-update.timer
  systemctl daemon-reload
  if systemctl enable --now browsevm-update.timer >/dev/null 2>&1; then
    ok "browsevm-update.timer enabled: a check 10 min after boot and every 6 h, rebuild when the base is 7 days old or a browser is newer"
  else
    warn "could not enable browsevm-update.timer"
  fi

  [[ -x /usr/bin/remote-viewer ]] ||
    warn "remote-viewer missing: sudo rpm-ostree install virt-viewer, reboot"
  [[ -x /usr/bin/bwrap ]] ||
    warn "bwrap missing: the viewer's sandbox (beta) cannot start; BROWSEVM_SANDBOX=0 browsevm ... starts without it"
  ok "$user: open 'browsevm Brave' from the app grid (or run: browsevm); closing the window stops the VM"
  ok "$user: log out and in once after a change of $PULSE_DIR/99-browsevm.conf (the viewer's sound socket comes with pipewire-pulse's next start)"
}

# the report's VM stopped, whatever happened in cmd_report (transient: nothing to put back)
report_restore() {
  "$CTL" stop >/dev/null 2>&1 || warn "browsevm-ctl stop failed: sudo $CTL stop"
}

cmd_report() {
  local st tmp log="$LOGDIR/$DOM-report.serial.log" shot=${BROWSEVM_REPORT_SHOT:-}
  local probe=${BROWSEVM_REPORT_PROBE:-}
  local secs=${BROWSEVM_REPORT_SECS:-240} t0 b=${1:-brave}
  [[ $# -le 1 ]] || die "report takes one browser at most"
  [[ $b == brave ]] || die "report [brave] (Mullvad Browser left the image 2026-12-11)"
  [[ $EUID -eq 0 ]] || die "run with sudo"
  [[ $secs =~ ^[0-9]+$ ]] || die "BROWSEVM_REPORT_SECS must be a number"
  if [[ -n $probe ]]; then
    [[ $probe =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5})( [0-9]{1,3}(\.[0-9]{1,3}){3}:[0-9]{1,5})*$ ]] ||
      die "BROWSEVM_REPORT_PROBE: '<ip>:<port> <ip>:<port> ...' (IPv4, one space between)"
    (( ${#probe} <= 200 )) || die "BROWSEVM_REPORT_PROBE: 200 characters at most"
  fi
  [[ -f $ETC/domain.xml && -x $CTL ]] || die "$ETC/domain.xml or $CTL missing: install first"
  if vm_active; then die "the VM is in use: close its window first"; fi
  st=$("${V[@]}" domstate "$DOM" 2>/dev/null || echo gone)
  [[ $st == gone ]] || die "domain $DOM is '$st' (shut off = an older persistent definition: install first)"

  tmp=$(mktemp -d)
  TMPD=$tmp
  sed "s|</devices>|  <serial type='pty'>\n      <log file='$log' append='off'/>\n    </serial>\n  </devices>|" \
      "$ETC/domain.xml" > "$tmp/report.xml"
  grep "<serial type='pty'>" "$tmp/report.xml" >/dev/null || die "could not add the serial port"
  if [[ -n $probe ]]; then
    # the guest reads it from /sys/firmware/dmi/entries/11-0/raw (SMBIOS type 11)
    # (the domain's sysinfo already holds the browser entry: one more entry next to it)
    sed -i "s|</oemStrings>|  <entry>browsevm-probe $probe</entry>\n    </oemStrings>|" "$tmp/report.xml"
    grep "<entry>browsevm-probe $probe</entry>" "$tmp/report.xml" >/dev/null &&
      grep "<smbios mode='sysinfo'/>" "$tmp/report.xml" >/dev/null || die "could not add the probe targets"
    ok "probe targets for the guest: $probe"
  fi

  chmod 0600 "$tmp/report.xml"
  rm -f -- "$log"     # an old report is never taken for this start's
  trap 'report_restore; [[ -n $TMPD ]] && rm -rf "$TMPD"' EXIT
  trap 'exit 130' INT TERM
  "$CTL" start "$b" "$tmp/report.xml" || die "browsevm-ctl start failed (journalctl -u virtqemud)"
  ok "started with $b and a serial port - the guest writes its report 1-3 min after boot"
  t0=$SECONDS
  while (( SECONDS - t0 < secs )); do
    if grep -a 'BROWSEVM-REPORT end' "$log" >/dev/null 2>&1; then break; fi
    # a guest that powered itself off writes nothing more: no need to wait for the time
    st=$("${V[@]}" domstate "$DOM" 2>/dev/null || echo gone)
    if [[ $st != running ]]; then
      warn "the VM is '$st' after $(( SECONDS - t0 )) s, before its report"
      break
    fi
    sleep 10
    printf '  %3d s  waiting for the report\n' $(( SECONDS - t0 ))
  done
  if [[ -n $shot ]]; then
    if "${V[@]}" screenshot "$DOM" "$shot" >/dev/null 2>&1; then ok "screenshot: $shot"
    else warn "screenshot failed"; fi
  fi
  echo
  if grep -a 'BROWSEVM-REPORT end' "$log" >/dev/null 2>&1; then
    sed -n '/BROWSEVM-REPORT begin/,/BROWSEVM-REPORT end/p' "$log" | plain
  else
    warn "no complete report in $secs s - what the serial port got:"
    tail -n 40 "$log" 2>/dev/null | plain || true
  fi
  echo
  report_restore
  trap '[[ -n $TMPD ]] && rm -rf "$TMPD"' EXIT
  trap - INT TERM
  ok "stopped (the report's transient domain is gone; the next start has no serial port)"
}

case "${1:-}" in
  build)   shift; cmd_build "$@" ;;
  update)  shift; cmd_update "$@" ;;
  newest)  shift; cmd_newest "$@" ;;
  install) shift; cmd_install "$@" ;;
  report)  shift; cmd_report "$@" ;;
  *)       sed -n '3,14p' "$0"; exit 2 ;;
esac

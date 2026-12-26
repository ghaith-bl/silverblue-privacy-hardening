#!/usr/bin/env bash
# =============================================================================
# harden-workstation.sh
# CIS Fedora Benchmark L2 (Workstation) - tailored for:
#   Fedora Silverblue 44, KVM/libvirt, Steam (Flatpak), Mullvad VPN (WireGuard)
#
# Usage:
#   ./harden-workstation.sh --list                 show sections
#   sudo ./harden-workstation.sh sysctl modules    run selected sections
#   sudo ./harden-workstation.sh all               run every section
#
# Every file this script replaces is copied first to:
#   /var/backups/hardening/<timestamp>/<original path>   (no folder when nothing changed)
# Each section ends with its changes or "no change"; a second run: no change anywhere.
# A failed command stops the run: section, line, command, then the summary.
#
# Deliberately NOT applied (would break this machine):
#   - overlay module blacklist  -> Silverblue composefs, podman/toolbox
#   - ip_forward = 0 / remove dnsmasq -> libvirt NAT network for KVM, rootful podman
#   - rp_filter = 1 (strict)    -> can drop WireGuard VPN traffic (using 2)
#   - lock after password expiry -> root is locked: an expired admin = no sudo at all
#   - auditd HALT               -> a full disk would halt the laptop
#   - auditd KEEP_LOGS          -> no limit, /var also holds /var/home (ROTATE, 40 x 32 MiB)
# =============================================================================
set -Eeuo pipefail

# -----------------------------------------------------------------------------
# Decisions - review before running
# -----------------------------------------------------------------------------
DISABLE_USB_STORAGE="no"     # "yes" = USB flash drives / external disks stop working
DISABLE_BLUETOOTH="no"       # "yes" = no Bluetooth headsets / game controllers
DISABLE_AVAHI="yes"          # "no"  if you use network printers or mDNS discovery (also passim)
GUEST_TOOLS=(open-vm-tools-desktop open-vm-tools virtualbox-guest-additions spice-vdagent)
                             # guesttools section: VM guest agents removed from the image (rpm-ostree
                             # override remove, next boot) when this machine is not a VM; () = keep
UNUSED_PACKAGES=(ibus-typing-booster)  # guesttools section: other image packages removed the same way (VM or
                             # not). ibus-typing-booster: word prediction, learns what is typed; ibus
                             # started it with no such input source set. () = keep
ENABLE_NOISY_AUDIT="no"      # "yes" = log every chmod/chown/delete/denied-open by users (very noisy with Steam/Brave)
MAKE_AUDIT_IMMUTABLE="yes"   # "yes" = audit rules locked until reboot (-e 2): a rule change needs a reboot
SSH_SERVER="off"             # sshd section: "off" = no SSH server at all: sshd masked, and systemd's own
                             # local SSH socket too (kernel arg systemd.ssh_auto=no + masked).
                             # "on" = sshd usable so other machines can SSH INTO this laptop: keys
                             # only, members of group sshusers only; refused (stays masked) while
                             # no member has a key. Outgoing ssh to VMs / homelab works either way.
PRINTING="off"               # services section: "off" = CUPS + cups-browsed masked (no printing, no
                             # printer discovery); "on" = leave them
FINGERPRINT="disable"        # "keep" if you use a fingerprint reader ("disable" avoids fast faillock lockouts)
MIC_DISABLE="all"            # WirePlumber: "all" = every mic off (laptop, jack, USB, Bluetooth)
                             # "internal" = laptop mic + 3.5mm jack mic off (USB / Bluetooth work)
                             # "no" = leave microphones alone
IDLE_LOCK_SECONDS=900        # screen locks after 15 minutes idle
LOCATION_OFF="yes"           # gnome section: GNOME location services and automatic time zone off
                             # (locked; the time zone stays as set), geoclue.service masked;
                             # "no" = leave
GNOME_PRIVACY="yes"          # gnome section, locked: no recent-files list or app usage kept, trash +
                             # temp files older than GNOME_OLD_FILES_DAYS removed, no problem
                             # reports / usage stats, no notifications on the lock screen, no
                             # name in the top bar / identity in notifications, camera +
                             # microphone off for apps (portal); "no" = leave
GNOME_OLD_FILES_DAYS=1       # gnome section (GNOME_PRIVACY): days before trash / temp files go
XWAYLAND="off"               # gnome section: "off" = the desktop session starts without XWayland
                             # (gnome-shell --no-x11): X11-only programs do not start; "on" =
                             # GNOME's default, started when a program asks for X11
PASS_MAX_DAYS=365            # pwage section: password max age (days) for new and existing accounts
PASS_MIN_DAYS=1              # pwage section: min days between changes (pwhistory counts: no 24
                             # changes in a row back to the old password); 0 = none
PASS_WARN_AGE=14             # pwage section: warning this many days before
MAC_MODE="random"            # "random" = new MAC on every connect (Wi-Fi + cable)
                             # "stable-ssid" = same random MAC per Wi-Fi network (Fedora default)
GENERIC_HOSTNAME="localhost" # hostname every network may see; "" = keep the current one
UPLINK_IPV6="off"            # netprivacy section: "off" = IPv6 off on every Wi-Fi / cable profile,
                             # a new network's on its first connect (dispatcher); "keep" = as set
KERNEL_ARGS=(initcall_blacklist=af_alg_init page_alloc.shuffle=1 rd.shell=0 rd.emergency=halt
             init_on_free=1 iommu.strict=1 hash_pointers=always proc_mem.force_override=never
             module.sig_enforce=1 debugfs=off bdev_allow_write_mounted=0)
                             # kargs section; () = add none
IOMMU="vendor"               # kargs section: "vendor" = IOMMU on for this CPU (Intel intel_iommu=on,
                             # AMD amd_iommu=force_isolation) + iommu.passthrough=0 (no device
                             # skips it); "no" = add none
EARLY_PCI_DMA_OFF="yes"      # kargs section: "yes" = efi=disable_early_pci_dma (EFI boot only): no
                             # PCI device may start DMA between the firmware and the IOMMU being
                             # up; some machines do not boot with it (rollback: previous entry
                             # in GRUB); "no" = add none
IA32_EMULATION="off"         # kargs section: "off" = ia32_emulation=off: no 32-bit programs or
                             # 32-bit system calls (Steam needs them: sudo tools/ia32.sh on,
                             # reboot; off again: tools/ia32.sh off or this section); "on" = add
                             # none
PTRACE_SCOPE=3               # sysctl section: 2 = only root may trace (gdb / strace need sudo);
                             # 3 = nobody, root included, one-way until reboot
MULLVAD_SOCKET_GROUP="mullvad"  # mullvad section: only this group may use the Mullvad CLI / GUI
                             # "" = any local user (Mullvad's default)
MULLVAD_VM_BRIDGES=(virbr0 virbr-browse)  # kvmlan section: libvirt bridges outside Mullvad's LAN
                             # block (Allow LAN stays off; same names as if_vm in firewall/hostfw.nft); () = none
BROWSEVM_BRIDGE="virbr-browse"  # browsevm section: bridge of libvirt network "browse" (same name as
                             # if_vm_iso in firewall/hostfw.nft and in MULLVAD_VM_BRIDGES)
BROWSEVM_NET="192.168.123"   # browsevm section: /24 of that network (host .1, DHCP .10-.20)
HOSTFW_LOCAL="/etc/hostfw/local.conf"  # browsevm section: its vpn_dns4 (the VPN's resolver inside
                             # the tunnel) is the only upstream of the VM's DNS
SVIRT_OFF_BOOLEANS=(virt_use_usb virt_use_nfs)  # svirt section: SELinux booleans turned off (what
                             # every VM process may reach on the host); () = leave them
USBGUARD_BLOCK_BLUETOOTH="yes" # usbguard section: USB Bluetooth adapters blocked in the rules
                             # generated from the devices present ("no" = allowed like the rest)
AUTO_UPDATE_POLICY="stage"   # autoupdate section: rpm-ostree automatic updates (daily timer): "stage" =
                             # download + prepare, applied at the next reboot; "check" = only look;
                             # "none" = off (manual rpm-ostree upgrade)
FLATPAK_AUTO_UPDATE="yes"    # autoupdate section: Flatpaks (system + every user's) updated daily; "no" = leave
FIRMWARE_METADATA_REFRESH="yes"  # autoupdate section: fwupd-refresh.timer on FIRMWARE_METADATA_CALENDAR
                             # (LVFS metadata through the tunnel; Fedora's own timer: every
                             # hour); fwupd never installs firmware by itself; "no" = leave
FIRMWARE_METADATA_CALENDAR="*-*-1/2"  # systemd OnCalendar of that timer: every second day
                             # (odd days of the month, 00:00 + up to 1 h random; missed while
                             # off: at boot)
FIRMWARE_REPORTS="no"        # autoupdate section: "no" = fwupd sends no reports to LVFS (no report
                             # address in /etc/fwupd/remotes.d, nothing automatic); other = leave
IDS="on"                     # ids section: Suricata network IDS (watches, never drops) on the uplink
                             # and the VM bridges, never the tunnel (docs/ids.md); needs suricata
                             # layered (rpm-ostree install suricata nmap, reboot); "off" = suricata
                             # and the rules timer stopped + disabled (files stay)
IDS_RULES_UPDATE="weekly"    # ids section: ET Open (selected categories) weekly via suricata-update,
                             # through the tunnel, as user suricata; "no" = local rules only, no
                             # download
APP_UNITS=(brave-browser)    # appunit section: desktop ids started as their own service (launcher
                             # forks before GNOME moves it: Chromium family); () = none
FAILLOCK_DENY=3              # pam section: failures in 15 min before a 15 min lock (STIG
                             # RHEL-10-600410: <= 3; CIS: <= 5)
FAILLOCK_DIR=/var/log/faillock  # pam section: tally kept over reboots (STIG RHEL-10-600430)
SUDO_TIMEOUT=0               # sudo section: minutes a sudo password stays valid; 0 = asked
                             # every time (STIG RHEL-10-600540; CIS allows up to 15).
                             # tools/admin-run.sh asks once per script
ADMIN_USER="${ADMIN_USER:-}" # accounts section: CLI-only admin (wheel, text console, hidden
                             # from GDM); "" = one account, the section does nothing
DAILY_USER="${DAILY_USER:-}" # accounts section: GNOME daily user, no sudo. Also the user of
                             # the desktop steps (cron.allow, shell rc files, mic, appunit)
                             # Names stay out of git: sudo ADMIN_USER=<a> DAILY_USER=<d> ./...
                             # (sudoers (ALL) ALL implies SETENV)
# desktop steps act on the daily user when it exists; one account: the sudo user
if [[ -n $DAILY_USER ]] && id "$DAILY_USER" >/dev/null 2>&1; then
  TARGET_USER=$DAILY_USER
else
  TARGET_USER="${SUDO_USER:-}"
fi

# created by the first backup of a run only: a run that replaces nothing leaves no folder
BACKUP_ROOT="/var/backups/hardening/$(date +%Y%m%d-%H%M%S)"
SECTIONS=(sysctl modules coredump journald gnome sudo pam pwage su accounts polkit services guesttools loopback cron sshd auditd audit-rules perms mic netprivacy mullvad kvmlan browsevm svirt usbguard appunit time autoupdate kargs homelock ids logseal integrity)
CUR_SECTION=""      # the section running now (error report, change list)
CHANGE_LOG=""       # file: one line "<section> TAB <what>" per change (pipelines run
                    # functions in a subshell: a variable would lose their changes)
DONE_SECTIONS=()    # sections run to the end
APPLIED_LIST="/etc/harden-workstation/applied"  # every section that ran to the end here once
                    # (name per line; harden-check reads it); tests point it elsewhere
DCONF_DB="/etc/dconf/db"    # gnome section: system dconf databases (location / privacy
                    # keyfiles); tests point it elsewhere
MIC_OLD_RULE="/etc/udev/rules.d/71-no-capture.rules"  # mic section removes it (2026-11-23,
                    # broke the speakers); tests point it elsewhere
YAMA_SCOPE="/proc/sys/kernel/yama/ptrace_scope"  # sysctl section: ptrace scope now (3 =
                    # one-way); tests point it elsewhere

# -----------------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------------
log()  { printf '\e[32m[+]\e[0m %s\n' "$*"; }
warn() { printf '\e[33m[!]\e[0m %s\n' "$*" >&2; }
die()  { printf '\e[31m[x]\e[0m %s\n' "$*" >&2; exit 1; }

# changed <what>: one change on this machine by the running section (file content, mode,
# unit state, account, firewall / profile setting, kernel arg). Reloads and restarts that
# follow a change are not counted. Second run on the same machine: no change anywhere.
changed() {
  [[ -n $CHANGE_LOG ]] || return 0
  printf '%s\t%s\n' "${CUR_SECTION:--}" "$*" >> "$CHANGE_LOG"
}

# section_changes [section]: number of changes of that section (default: the running one;
# the same change twice, e.g. two keys of one file, counts once)
section_changes() {
  [[ -n $CHANGE_LOG && -f $CHANGE_LOG ]] || { echo 0; return 0; }
  awk -F '\t' -v s="${1:-$CUR_SECTION}" '$1 == s && !seen[$0]++ { n++ } END { print n + 0 }' "$CHANGE_LOG"
}

# backup <path>...: copy to BACKUP_ROOT before a change; the first copy of a run stays
# (a second change of the same file in one run keeps the original)
backup() {
  local f
  for f in "$@"; do
    [[ -e "${BACKUP_ROOT}${f}" || -L "${BACKUP_ROOT}${f}" ]] && continue
    if [[ -e "$f" || -L "$f" ]]; then
      mkdir -p "${BACKUP_ROOT}$(dirname "$f")"
      cp -a "$f" "${BACKUP_ROOT}${f}"
    fi
  done
}

# same_mode <path> <mode>: octal mode of the file is <mode>
same_mode() { [[ $(( 8#$(stat -c %a "$1") )) -eq $(( 8#$2 )) ]]; }

# write_file <path> <mode>   (content comes from stdin). Same content: file not touched
# (mode set when it differs), no backup, no change
write_file() {
  local path="$1" mode="$2" tmp
  tmp=$(mktemp)
  cat > "$tmp"
  if [[ -f $path && ! -L $path ]] && cmp -s "$tmp" "$path"; then
    rm -f "$tmp"
    if ! same_mode "$path" "$mode"; then
      chmod "$mode" "$path"; log "$path -> $mode"; changed "$path mode $mode"
    fi
    return 0
  fi
  backup "$path"
  mkdir -p "$(dirname "$path")"
  cat "$tmp" > "$path"
  rm -f "$tmp"
  chmod "$mode" "$path"
  restorecon -F "$path" 2>/dev/null || true
  log "wrote $path"
  changed "$path"
}

# commit_file <path> <tmp>: <tmp> = new content of <path>. Differs: backup, written in
# place (owner, mode and label of an existing file stay), change. <tmp> removed
commit_file() {
  local path="$1" tmp="$2"
  if [[ -f $path ]] && cmp -s "$tmp" "$path"; then rm -f "$tmp"; return 0; fi
  backup "$path"
  cat "$tmp" > "$path"
  rm -f "$tmp"
  restorecon -F "$path" 2>/dev/null || true
  changed "$path"
}

# set_kv <file> <key> <value>   ->   "key = value" (replaces commented or existing line)
set_kv() {
  local file="$1" key="$2" val="$3" tmp
  tmp=$(mktemp)
  if [[ -f $file ]]; then cat "$file" > "$tmp"; fi
  if grep -Eq "^[#[:space:]]*${key}[[:space:]]*=" "$tmp"; then
    sed -i -E "s|^[#[:space:]]*${key}[[:space:]]*=.*|${key} = ${val}|" "$tmp"
  else
    printf '%s = %s\n' "$key" "$val" >> "$tmp"
  fi
  commit_file "$file" "$tmp"
}

# set_flag <file> <word>   ->   a line with only that word (uncomments "# word")
set_flag() {
  local file="$1" word="$2" tmp
  tmp=$(mktemp)
  if [[ -f $file ]]; then cat "$file" > "$tmp"; fi
  if grep -Eq "^[#[:space:]]*${word}[[:space:]]*$" "$tmp"; then
    sed -i -E "s|^[#[:space:]]*${word}[[:space:]]*$|${word}|" "$tmp"
  else
    printf '%s\n' "$word" >> "$tmp"
  fi
  commit_file "$file" "$tmp"
}

# set_mode <mode> <path>...: only where it differs
set_mode() {
  local mode="$1" f
  shift
  for f in "$@"; do
    if ! same_mode "$f" "$mode"; then chmod "$mode" "$f"; changed "$f mode $mode"; fi
  done
}

# set_owner_mode <owner:group> <mode> <path>...: only where it differs
set_owner_mode() {
  local own="$1" mode="$2" f
  shift 2
  for f in "$@"; do
    if [[ $(stat -c %U:%G "$f") != "$own" ]]; then chown "$own" "$f"; changed "$f owner $own"; fi
    if ! same_mode "$f" "$mode"; then chmod "$mode" "$f"; changed "$f mode $mode"; fi
  done
}

unit_exists() { systemctl list-unit-files --no-legend "$1" 2>/dev/null | grep . >/dev/null; }
# no 'cmd | grep -q' under pipefail: grep -q quits at the first match, the writer can get
# SIGPIPE and the pipe fails although the line was there (docs/lessons-learned.md)
in_group() { [[ " $(id -nG "$1" 2>/dev/null) " == *" $2 "* ]]; }

# unit_state <unit>: systemctl is-enabled output (masked, enabled, disabled, static, ...)
unit_state() { systemctl is-enabled "$1" 2>/dev/null || true; }

mask_units() {
  local u
  for u in "$@"; do
    if unit_exists "$u"; then
      if [[ $(unit_state "$u") == masked* ]] && ! systemctl is-active -q "$u"; then continue; fi
      if systemctl mask --now "$u" >/dev/null 2>&1; then
        log "masked $u"; changed "masked $u"
        # a failed state from before the mask stays listed (systemctl --failed) until reset
        systemctl reset-failed "$u" >/dev/null 2>&1 || true
      else warn "could not mask $u"; fi
    fi
  done
}

# enable_unit <unit> [now]: enabled (and started with now) unless it is already
enable_unit() {
  local u="$1" now="${2:-}"
  if [[ $(unit_state "$u") != enabled ]]; then
    systemctl enable "$u" >/dev/null 2>&1 || return 1
    changed "enabled $u"
  fi
  if [[ $now == now ]] && ! systemctl is-active -q "$u"; then
    systemctl start "$u" >/dev/null 2>&1 || return 1
    changed "started $u"
  fi
  return 0
}

user_home() { getent passwd "$1" | cut -d: -f6; }

# home_owner_only <home>: mode 700, or 710 whose ACL is the owner + HOME_WATCHER x only
# (the group-class bits of a file with an ACL are its mask: group itself still ---)
home_owner_only() {
  local m acl
  m=$(stat -c %a -- "$1")
  [[ $m == 700 ]] && return 0
  [[ $m == 710 ]] && command -v getfacl >/dev/null || return 1
  acl=$(getfacl -cp -- "$1" 2>/dev/null | sed '/^$/d' | LC_ALL=C sort | paste -sd' ')
  [[ $acl == "group::--- mask::--x other::--- user::rwx user:${HOME_WATCHER:-sectop-home}:--x" ]]
}

# immutable <path>: chattr +i set (first lsattr field holds a lowercase i; no link followed)
immutable() { [[ ! -L $1 && $(lsattr -d -- "$1" 2>/dev/null) =~ ^[^[:space:]]*i ]]; }

# add_karg <arg>...   rpm-ostree: one new deployment for all missing args, used from the
# next boot; the deployment booted now stays in GRUB (rollback)
add_karg() {
  local karg have
  local -a missing=()
  if ! command -v rpm-ostree >/dev/null; then
    warn "no rpm-ostree: add kernel args yourself: $*"; return 0
  fi
  have=" $(rpm-ostree kargs) "
  for karg in "$@"; do
    if [[ $have == *" $karg "* ]]; then log "kernel arg $karg already set"
    else missing+=("--append=$karg"); fi
  done
  (( ${#missing[@]} )) || return 0
  if rpm-ostree kargs "${missing[@]}" >/dev/null; then
    log "kernel args added (used from the next boot): ${missing[*]#--append=}"
    changed "kernel args ${missing[*]#--append=}"
  else
    warn "rpm-ostree kargs ${missing[*]} failed"
  fi
}

# -----------------------------------------------------------------------------
# Sections
# -----------------------------------------------------------------------------
sec_sysctl() {
  [[ $PTRACE_SCOPE =~ ^[123]$ ]] || die "PTRACE_SCOPE must be 1, 2 or 3"
  write_file /etc/sysctl.d/90-hardening.conf 0644 <<EOF
# ---- Kernel ----
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
# PTRACE_SCOPE: 2 = admin-only attach (only CAP_SYS_PTRACE may trace: gdb / strace need
# sudo); 3 = no attach for anyone, root included. CIS RHEL 9 v3.0.0 accepts 1, 2 or 3
# and recommends 2; RHEL 9 STIG wants 1; KSPP recommends 3. 3 cannot be lowered until reboot.
kernel.yama.ptrace_scope = ${PTRACE_SCOPE}
kernel.randomize_va_space = 2
kernel.kexec_load_disabled = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1

# ---- Kernel attack surface (not CIS: KSPP recommended settings, 2026-11-16) ----
# io_uring off for every process (RHEL >= 9.3 default; Google: most kernel exploits of
# its 2022 bounty). Audit rule io-uring logs every refused try (audit-rules section).
kernel.io_uring_disabled = 2
# no automatic load of tty line discipline modules by unprivileged programs
dev.tty.ldisc_autoload = 0
# no O_CREAT open of another user's FIFO / file in world- or group-writable sticky dirs
fs.protected_fifos = 2
fs.protected_regular = 2
# Magic SysRq keys off
kernel.sysrq = 0
# panic after 100 WARN / Oops in one boot: stops exploits that retry until they win
kernel.warn_limit = 100
kernel.oops_limit = 100
# most random bits for mmap addresses (kernel maximum: 64-bit 32, 32-bit programs 16)
vm.mmap_rnd_bits = 32
vm.mmap_rnd_compat_bits = 16

# ---- IPv4 ----
# net.ipv4.ip_forward is intentionally NOT set to 0: libvirt NAT (KVM) needs it.
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
# 2 = loose mode. CIS asks for 1 (strict), which can drop WireGuard (VPN) traffic.
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1

# ---- IPv6 ----
# NetworkManager processes Router Advertisements itself, so the kernel does not need to.
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
# No IPv6 consumer here (libvirt default network is IPv4-only, podman default
# network has no IPv6). If you later create an IPv6 podman/libvirt network,
# remove these two lines.
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
EOF
  if sysctl_apply; then log "sysctl applied"; else warn "sysctl --system reported errors (above): every key checked now"; fi
  sysctl_verify /etc/sysctl.d/90-hardening.conf
}

# sysctl_verify <file>: every "key = value" of the file is the live value now
# (sysctl -n). A key that differs or is missing stops the section, named with wanted vs
# live (before 2026-12-05 a failed key was a warning and the section counted as done; a
# later file in sysctl.d or a kernel without the key went unseen). ptrace_scope live 3
# while the file wants less: stricter now, one-way until reboot: a warning, not a failure.
sysctl_verify() {
  local file=$1 line key want live n=0 bad=0
  while IFS= read -r line; do
    [[ $line =~ ^[[:space:]]*([A-Za-z0-9_.-]+)[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$ ]] || continue
    key=${BASH_REMATCH[1]} want=${BASH_REMATCH[2]}
    n=$((n + 1))
    if ! live=$(sysctl -n -- "$key" 2>/dev/null); then
      warn "sysctl $key: not in this kernel (want $want)"; bad=$((bad + 1)); continue
    fi
    live=$(printf '%s' "$live" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
    want=$(printf '%s' "$want" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
    if [[ $live == "$want" ]]; then continue; fi
    if [[ $key == kernel.yama.ptrace_scope && $live == 3 ]]; then
      warn "sysctl $key: live 3 (one-way until reboot), $want after the next boot"
      continue
    fi
    warn "sysctl $key: want $want, live $live"; bad=$((bad + 1))
  done < "$file"
  (( bad == 0 )) || die "sysctl: $bad of $n keys not as $file says (above): section failed"
  log "sysctl: all $n keys live as $file says"
}

# sysctl_apply: sysctl --system. Scope 3 is one-way: the kernel refuses any later write of
# kernel.yama.ptrace_scope, the same value too (EINVAL), so every run after the first got
# "Invalid argument" for it (90-hardening.conf and Fedora's 10-default-yama-scope.conf).
# That line alone, with the scope already PTRACE_SCOPE, is not a failure; anything else is
sysctl_apply() {
  local err rest
  err=$(sysctl --system 2>&1 >/dev/null) && return 0
  rest=$(printf '%s\n' "$err" |
         grep -vxF 'sysctl: setting key "kernel.yama.ptrace_scope": Invalid argument' || true)
  if [[ -z $rest && $(cat "$YAMA_SCOPE" 2>/dev/null) == 3 && $PTRACE_SCOPE == 3 ]]; then
    log "kernel.yama.ptrace_scope already 3 (one-way until reboot): its write refused, as expected"
    return 0
  fi
  printf '%s\n' "$err" >&2
  return 1
}

sec_modules() {
  local m mods=(cramfs freevxfs hfs hfsplus jffs2 squashfs udf atm can dccp rds sctp tipc firewire-core)
  if [[ $DISABLE_USB_STORAGE == yes ]]; then mods+=(usb-storage); fi
  {
    echo "# CIS: unused filesystems and network protocols"
    echo "# overlay is NOT listed on purpose (Silverblue composefs, podman/toolbox)"
    for m in "${mods[@]}"; do
      printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m"
    done
  } | write_file /etc/modprobe.d/90-cis-blacklist.conf 0644
  log "modules blocked (already-loaded ones go away after reboot)"
}

sec_coredump() {
  write_file /etc/systemd/coredump.conf.d/90-cis.conf 0644 <<'EOF'
[Coredump]
Storage=none
ProcessSizeMax=0
EOF
  write_file /etc/security/limits.d/90-cis-coredump.conf 0644 <<'EOF'
*    hard    core    0
EOF
  (( $(section_changes) == 0 )) || systemctl daemon-reload
}

sec_journald() {
  local main=/etc/systemd/journald.conf tmp
  write_file /etc/systemd/journald.conf.d/90-cis.conf 0644 <<'EOF'
[Journal]
Storage=persistent
Compress=yes
ForwardToSyslog=no
MaxRetentionSec=1month
EOF
  # One place per setting (review 2026-11-17): the drop-in above. The copy of
  # ForwardToSyslog this script wrote into the main file for the scanner (it reads only
  # /etc/systemd/journald.conf) goes; the scanner's fail is a false positive
  # (docs/deviations.md). Fedora 44 has no main file in /etc (defaults in /usr/lib).
  # A main file with other content stays: drop-ins win over it.
  tmp=$(mktemp)
  printf '%s\n' '# CIS: ForwardToSyslog also here for scanners; settings: journald.conf.d/90-cis.conf' \
    '[Journal]' 'ForwardToSyslog=no' > "$tmp"
  if [[ -f $main && ! -L $main ]] && cmp -s "$tmp" "$main"; then
    backup "$main"; rm -f "$main"
    log "removed $main (scanner copy; the setting stays in journald.conf.d/90-cis.conf)"
    changed "removed $main"
  fi
  rm -f "$tmp"
  if (( $(section_changes) )); then
    if systemctl restart systemd-journald; then log "journald restarted"; else warn "restart journald failed"; fi
  fi
}

# gnome_privacy: dconf db "local" keyfile 91-privacy + its locks, from LOCATION_OFF and
# GNOME_PRIVACY (both "no": the two files go). Locked keys: the user cannot turn them back
# on in Settings. LOCATION_OFF: geoclue.service masked too (it serves the location over
# D-Bus, Wi-Fi networks sent to a lookup service; with location off nothing should ask)
gnome_privacy() {
  local kf="$DCONF_DB/local.d/91-privacy" lk="$DCONF_DB/local.d/locks/91-privacy" f
  local keys="" locks=""
  if [[ $LOCATION_OFF == yes ]]; then
    keys+='[org/gnome/system/location]
enabled=false

[org/gnome/desktop/datetime]
automatic-timezone=false

'
    locks+='/org/gnome/system/location/enabled
/org/gnome/desktop/datetime/automatic-timezone
'
  fi
  if [[ $GNOME_PRIVACY == yes ]]; then
    keys+="[org/gnome/desktop/privacy]
remember-recent-files=false
recent-files-max-age=1
remember-app-usage=false
remove-old-trash-files=true
remove-old-temp-files=true
old-files-age=uint32 ${GNOME_OLD_FILES_DAYS}
report-technical-problems=false
send-software-usage-stats=false
hide-identity=true
show-full-name-in-top-bar=false
disable-camera=true
disable-microphone=true

[org/gnome/desktop/notifications]
show-in-lock-screen=false

[org/gnome/system/dns-sd]
display-local='disabled'

"
    locks+='/org/gnome/desktop/privacy/remember-recent-files
/org/gnome/desktop/privacy/recent-files-max-age
/org/gnome/desktop/privacy/remember-app-usage
/org/gnome/desktop/privacy/remove-old-trash-files
/org/gnome/desktop/privacy/remove-old-temp-files
/org/gnome/desktop/privacy/old-files-age
/org/gnome/desktop/privacy/report-technical-problems
/org/gnome/desktop/privacy/send-software-usage-stats
/org/gnome/desktop/privacy/hide-identity
/org/gnome/desktop/privacy/show-full-name-in-top-bar
/org/gnome/desktop/privacy/disable-camera
/org/gnome/desktop/privacy/disable-microphone
/org/gnome/desktop/notifications/show-in-lock-screen
/org/gnome/system/dns-sd/display-local
'
  fi
  if [[ -n $keys ]]; then
    printf '%s' "${keys%$'\n'}" | write_file "$kf" 0644
    printf '%s' "$locks" | write_file "$lk" 0644
  else
    for f in "$kf" "$lk"; do
      if [[ -e $f || -L $f ]]; then backup "$f"; rm -f "$f"; log "removed $f"; changed "removed $f"; fi
    done
  fi
  if [[ $LOCATION_OFF == yes ]]; then mask_units geoclue.service; fi
}

# XWayland off (CIS wants it too, with gdm's WaylandEnable=false, which GDM 50 no longer
# reads). mutter's own option --no-x11, added to the
# start line of the unit GNOME ships, for the desktop session only: the login screen
# (another instance of the unit) keeps its line. Next login. The option must be there: with
# an unknown one GNOME Shell does not start and nobody can log in
USER_UNITS=/usr/lib/systemd/user            # tests: other folders
USER_UNITS_ETC=/etc/systemd/user
MUTTER_LIBS=/usr/lib64
gnome_xwayland() {
  local unit="$USER_UNITS/org.gnome.Shell@.service" start
  local f="$USER_UNITS_ETC/org.gnome.Shell@user.service.d/50-no-x11.conf"
  if [[ $XWAYLAND != off ]]; then
    if [[ -e $f || -L $f ]]; then
      backup "$f"; rm -f "$f"; rmdir --ignore-fail-on-non-empty "$(dirname "$f")"
      log "removed $f (XWayland back at the next login)"; changed "removed $f"
    fi
    return 0
  fi
  start=$(grep '^ExecStart=' "$unit" 2>/dev/null || true)
  if [[ ! $start =~ ^ExecStart=/usr/bin/gnome-shell( [^$'\n']*)?$ ]]; then
    warn "XWayland left as it is: no single gnome-shell start line in $unit"; return 0
  fi
  if ! grep -qsF -- 'no-x11' "$MUTTER_LIBS"/libmutter-*.so.*; then
    warn "XWayland left as it is: this mutter has no option --no-x11"; return 0
  fi
  write_file "$f" 0644 <<EOF
# harden-workstation.sh gnome: XWAYLAND=off, no X11 programs in the desktop session.
# The start line is the one of $unit + --no-x11: after a new
# GNOME version run the gnome section again. GNOME does not start: remove this file
[Service]
ExecStart=
$start --no-x11
EOF
}

sec_gnome() {
  local profile_src content f
  if ! grep -qs 'system-db:local' /etc/dconf/profile/user /usr/share/dconf/profile/user; then
    profile_src=/etc/dconf/profile/user
    [[ -e $profile_src ]] || profile_src=/usr/share/dconf/profile/user
    if [[ -e $profile_src ]]; then content=$(cat "$profile_src"); else content="user-db:user"; fi
    printf '%s\nsystem-db:local\n' "$content" | write_file /etc/dconf/profile/user 0644
  fi

  write_file /etc/dconf/db/local.d/90-cis-hardening 0644 <<EOF
[org/gnome/desktop/media-handling]
automount=false
automount-open=false
autorun-never=true

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 5

[org/gnome/desktop/session]
idle-delay=uint32 ${IDLE_LOCK_SECONDS}
EOF

  write_file /etc/dconf/db/local.d/locks/90-cis-hardening 0644 <<'EOF'
/org/gnome/desktop/media-handling/automount
/org/gnome/desktop/media-handling/automount-open
/org/gnome/desktop/media-handling/autorun-never
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
/org/gnome/desktop/session/idle-delay
EOF

  if grep -qs 'system-db:gdm' /etc/dconf/profile/gdm /usr/share/dconf/profile/gdm; then
    # login screen: password only. Switchable authentication (GDM 50: passkey
    # and web login ride on it, own keys; GDM 51 dropped those two) and smartcard off,
    # fingerprint too with FINGERPRINT=disable. Their PAM services (gdm-switchable-auth,
    # gdm-smartcard, gdm-fingerprint) use authselect stubs that refuse every user; the
    # locked keys keep GDM off them if a later profile gives them a real stack
    local -a gdm_off=(enable-switchable-authentication enable-passkey-authentication
                      enable-web-authentication enable-smartcard-authentication)
    if [[ $FINGERPRINT == disable ]]; then gdm_off+=(enable-fingerprint-authentication); fi
    {
      printf '[org/gnome/login-screen]\ndisable-user-list=true\n'
      printf '%s=false\n' "${gdm_off[@]}"
    } | write_file /etc/dconf/db/gdm.d/90-cis-hardening 0644
    printf '/org/gnome/login-screen/%s\n' disable-user-list "${gdm_off[@]}" |
      write_file /etc/dconf/db/gdm.d/locks/90-cis-hardening 0644
    log "GDM: password login only (off + locked: ${gdm_off[*]#enable-})"
  else
    warn "gdm dconf profile not found - login user list and GDM login methods left as they are"
  fi
  # One place per setting (review 2026-11-17): disable-user-list stays in db "gdm"
  # above. The copy in db "distro" (scap-security-guide checks only there) goes; the
  # scanner's fail is a false positive (docs/deviations.md)
  for f in /etc/dconf/db/distro.d/90-cis-hardening /etc/dconf/db/distro.d/locks/90-cis-hardening; do
    if [[ -e $f || -L $f ]]; then
      backup "$f"; rm -f "$f"; log "removed $f (scanner copy)"; changed "removed $f"
    fi
  done
  gnome_privacy
  gnome_xwayland
  if (( $(section_changes) )); then
    if dconf update; then log "dconf databases updated (log out/in to see changes)"
    else warn "dconf update failed - run: sudo dconf update"; fi
  fi
}

# sudo: no cached password (STIG RHEL-10-600540 fix value, NIST IA-11): every sudo asks.
# Admin scripts still ask once: tools/admin-run.sh runs the whole script in one sudo.
# Always the invoking user's own password (RHEL-10-600550: !targetpw !rootpw !runaspw)
sec_sudo() {
  local tmp
  [[ $SUDO_TIMEOUT =~ ^[0-9]+$ ]] || die "SUDO_TIMEOUT must be a number of minutes (0 = always ask)"
  tmp=$(mktemp)
  cat > "$tmp" <<EOF
Defaults use_pty
Defaults logfile="/var/log/sudo.log"
Defaults timestamp_timeout=$SUDO_TIMEOUT
Defaults !targetpw
Defaults !rootpw
Defaults !runaspw
EOF
  if visudo -cqf "$tmp"; then
    write_file /etc/sudoers.d/90-cis 0440 < "$tmp"
    if ! visudo -cq; then
      rm -f /etc/sudoers.d/90-cis
      die "full sudoers check failed - removed /etc/sudoers.d/90-cis"
    fi
  else
    warn "sudoers snippet failed validation - not installed"
  fi
  rm -f "$tmp"
}

sec_pam() {
  local profile feat current

  if ! authselect check >/dev/null 2>&1; then
    warn "authselect reports manual PAM edits - skipping PAM section"
    return 0
  fi
  current=" $(authselect current --raw) "
  profile=${current# }; profile=${profile%% *}
  if [[ $current == *" with-fingerprint "* ]]; then
    if [[ $FINGERPRINT == disable ]]; then
      authselect disable-feature with-fingerprint >/dev/null
      log "authselect: disabled with-fingerprint"; changed "authselect -with-fingerprint"
    else
      warn "with-fingerprint is enabled: failed fingerprint reads can count toward faillock lockouts"
    fi
  fi
  # nss-mdns (with-mdns4 / with-mdns6): .local names through avahi, which is masked here
  # (DISABLE_AVAHI): the hosts line only waits for it. Off unless avahi is kept
  if [[ $DISABLE_AVAHI == yes ]]; then
    for feat in with-mdns4 with-mdns6; do
      if [[ $current == *" $feat "* ]]; then
        authselect disable-feature "$feat" >/dev/null
        log "authselect: disabled $feat (avahi masked)"; changed "authselect -$feat"
      fi
    done
  fi
  for feat in with-faillock with-pwhistory without-nullok; do
    if [[ $current == *" $feat "* ]]; then
      continue
    elif authselect list-features "$profile" | grep -x "$feat" >/dev/null; then
      authselect enable-feature "$feat" >/dev/null
      log "authselect: enabled $feat"; changed "authselect +$feat"
    else
      warn "authselect profile '$profile' has no feature '$feat'"
    fi
  done
  if (( $(section_changes) )); then authselect apply-changes >/dev/null; fi

  # faillock: DISA STIG RHEL 10 (RHEL-10-600410 deny <= 3, 600420 fail_interval >= 900,
  # 600415 even_deny_root, 600430 dir that survives a reboot, audit), except unlock_time:
  # 900, not 0 (600425): one admin and root locked, so a permanent lock would need a
  # rescue boot (NIST SP 800-53 AC-7 allows a time-limited lock; docs/deviations.md)
  local fl=/etc/security/faillock.conf w
  set_kv "$fl" deny "$FAILLOCK_DENY"
  set_kv "$fl" fail_interval 900
  set_kv "$fl" unlock_time 900
  for w in silent audit even_deny_root; do set_flag "$fl" "$w"; done
  faillock_dir "$fl"
  set_kv /etc/security/pwhistory.conf remember 24
  log "faillock: $FAILLOCK_DENY failures in 15 min -> locked 15 min, root too, audited | pwhistory: last 24 passwords"

  # Written to the main pwquality.conf (the scanner only checks that file). minlen 15: NIST
  # SP 800-63B-4 minimum for a password used alone (CIS: 14); minclass 4: CIS (deviations.md)
  local pq=/etc/security/pwquality.conf kv
  for kv in minlen=15 minclass=4 difok=2 maxrepeat=3 maxsequence=3 dictcheck=1; do
    set_kv "$pq" "${kv%%=*}" "${kv#*=}"
  done
  if ! grep -qx 'enforce_for_root' "$pq"; then
    backup "$pq"; echo 'enforce_for_root' >> "$pq"; changed "$pq enforce_for_root"
  fi
  if [[ -e /etc/security/pwquality.conf.d/90-cis.conf ]]; then
    backup /etc/security/pwquality.conf.d/90-cis.conf
    rm -f /etc/security/pwquality.conf.d/90-cis.conf
    changed "removed /etc/security/pwquality.conf.d/90-cis.conf"
  fi
  log "pwquality: min 15 chars, 4 character classes, dictionary check"
}

# faillock tally in FAILLOCK_DIR (kept over reboots; /run/faillock is not), labeled
# faillog_t like /run/faillock (as scap-security-guide's fix for the STIG rule). Without
# semanage the default /run/faillock stays: pam_faillock could not write an unlabeled dir
faillock_dir() {
  local fl="$1" d=$FAILLOCK_DIR
  [[ $d =~ ^/var/[a-z/]+$ ]] || die "FAILLOCK_DIR must be a plain path under /var"
  if ! command -v semanage >/dev/null; then
    warn "no semanage: faillock tally left in /run/faillock (cleared at boot)"
    return 0
  fi
  if [[ ! -d $d ]]; then install -d -m 0755 -o root -g root "$d"; changed "dir $d"; fi
  set_owner_mode root:root 0755 "$d"
  if ! grep -Fq "$d(/.*)?" < <(semanage fcontext -l -C 2>/dev/null); then
    semanage fcontext -a -t faillog_t "$d(/.*)?"
    changed "SELinux file context $d faillog_t"
  fi
  if [[ $(stat -c %C "$d") != *:faillog_t:* ]]; then restorecon -R "$d"; changed "$d relabeled"; fi
  [[ $(stat -c %C "$d") == *:faillog_t:* ]] || die "$d is not faillog_t after restorecon"
  set_kv "$fl" dir "$d"
}

## CIS: password aging. login.defs (new accounts) + chage on every login account (uid >= 1000
## with a usable password): max age, warning, min age (pwhistory counts; root can still
## change any password the same day: sudo passwd <user>). No INACTIVE lock: root is locked,
## an expired + locked admin = no sudo. An account whose password would expire within the
## warning days is skipped: change that password first, then run the section again.
sec_pwage() {
  local defs=/etc/login.defs u uid shell hash last min max warnd today kv tmp
  for kv in "$PASS_MAX_DAYS" "$PASS_MIN_DAYS" "$PASS_WARN_AGE"; do
    [[ $kv =~ ^(0|[1-9][0-9]{0,4})$ ]] || die "PASS_MAX_DAYS, PASS_MIN_DAYS, PASS_WARN_AGE: whole numbers"
  done
  (( PASS_MIN_DAYS < PASS_MAX_DAYS - PASS_WARN_AGE )) ||
    die "PASS_MIN_DAYS must be below PASS_MAX_DAYS - PASS_WARN_AGE"
  today=$(( $(date +%s) / 86400 ))
  tmp=$(mktemp)
  cat "$defs" > "$tmp"
  for kv in "PASS_MAX_DAYS $PASS_MAX_DAYS" "PASS_MIN_DAYS $PASS_MIN_DAYS" "PASS_WARN_AGE $PASS_WARN_AGE"; do
    if grep -Eq "^[[:space:]]*${kv%% *}[[:space:]]" "$tmp"; then      # set lines, not comments
      sed -i -E "s/^[[:space:]]*${kv%% *}[[:space:]].*/${kv%% *}\t${kv#* }/" "$tmp"
    else
      printf '%s\t%s\n' "${kv%% *}" "${kv#* }" >> "$tmp"
    fi
  done
  commit_file "$defs" "$tmp"
  log "login.defs: PASS_MAX_DAYS $PASS_MAX_DAYS, PASS_MIN_DAYS $PASS_MIN_DAYS, PASS_WARN_AGE $PASS_WARN_AGE"
  while IFS=: read -r u _ uid _ _ _ shell; do
    (( uid >= 1000 && uid < 60000 )) || continue
    [[ $shell == */nologin || $shell == */false ]] && continue
    IFS=: read -r _ hash last min max warnd _ < <(getent shadow "$u")
    [[ $hash == [\!\*]* || -z $hash ]] && { log "$u: no usable password - skipped"; continue; }
    if [[ -z $last || $last == 0 ]] || (( today - last >= PASS_MAX_DAYS - PASS_WARN_AGE )); then
      if [[ -z $last || $last == 0 ]]; then last="never"; else last="$(( today - last )) days ago"; fi
      warn "$u: password last changed $last - change it first, skipped"
      continue
    fi
    if [[ $max == "$PASS_MAX_DAYS" && $min == "$PASS_MIN_DAYS" && $warnd == "$PASS_WARN_AGE" ]]; then
      log "$u: max $PASS_MAX_DAYS days, min $PASS_MIN_DAYS, warning $PASS_WARN_AGE already"
      continue
    fi
    chage -M "$PASS_MAX_DAYS" -m "$PASS_MIN_DAYS" -W "$PASS_WARN_AGE" "$u"
    log "$u: max $PASS_MAX_DAYS days, min $PASS_MIN_DAYS, warning $PASS_WARN_AGE (changed $(( today - last )) days ago)"
    changed "$u password aging"
  done < <(getent passwd)
}

sec_su() {
  if ! getent group sugroup >/dev/null; then groupadd sugroup; changed "group sugroup"; fi
  if [[ -n "$(getent group sugroup | cut -d: -f4)" ]]; then
    warn "group sugroup has members - su rule not added"
    return 0
  fi
  # requisite, not required (CIS text): a refused user leaves the stack at once, so
  # pam_faillock (system-auth) never counts a su try against the target account: a
  # program in the daily session could otherwise lock the admin with su <admin>
  if grep -Eq '^auth[[:space:]]+requisite[[:space:]]+pam_wheel\.so.*group=sugroup' /etc/pam.d/su; then
    log "su already restricted (requisite)"
    return 0
  fi
  backup /etc/pam.d/su
  if grep -Eq '^auth[[:space:]]+required[[:space:]]+pam_wheel\.so.*group=sugroup' /etc/pam.d/su; then
    sed -i -E 's/^auth([[:space:]]+)required([[:space:]]+pam_wheel\.so.*group=sugroup)/auth\1requisite\2/' /etc/pam.d/su
  else
    sed -i -E '/^auth[[:space:]]+sufficient[[:space:]]+pam_rootok\.so/a auth            requisite       pam_wheel.so use_uid group=sugroup' /etc/pam.d/su
  fi
  if grep -Eq '^auth[[:space:]]+requisite[[:space:]]+pam_wheel\.so.*group=sugroup' /etc/pam.d/su; then
    log "su restricted to the empty group sugroup, requisite (use sudo instead)"
    changed "/etc/pam.d/su pam_wheel requisite group=sugroup"

  else
    warn "pam_rootok line not found in /etc/pam.d/su - nothing changed"
  fi
}

## Admin home (not CIS). A script handed to the admin runs as the admin: it
## could put an alias, a function or a PATH entry for sudo into a file the admin's shell
## reads, and catch the password at the next sudo. Here:
## - shell start files = accounts/admin.* (fixed PATH, no ~/.bashrc.d, readline includes
##   /etc/inputrc), immutable (chattr +i: no write, rename, delete or chmod, not even by the
##   owner). Owner stays the admin: CIS 7.2.9 rules want that, and a root-owned file in a
##   home the admin owns protects nothing (the admin can rename it and put its own there)
## - files bash, /etc/profile.d or bash-completion read at start, unused here, removed
##   (backup first): .profile .bash_login (read only without .bash_profile), .bash_completion,
##   .i18n (lang.sh), .config/bash_completion
## - the top of the home, .config, .local, .local/share immutable (those present): nothing
##   new there, so none of the files above, no git config. Also .config/systemd,
##   .local/share/systemd (timer stamps live there) and .local/share/flatpak, if present:
##   no user/ (user units) or exports/ (XDG_DATA_DIRS: completions) can be made in them.
##   Directories already inside stay writable: tools/check-accounts.sh lists them, FAIL on
##   known places that run code
## Not covered (THREAT_MODEL.md): a process the script left running until logout / reboot,
## the admin's own clones. Cost: nothing new at those levels without root (sudo chattr -i)
ADMIN_RC=(bash_profile bashrc bash_logout inputrc)
ADMIN_GONE=(.profile .bash_login .bash_completion .i18n .config/bash_completion)
# under the home, inner first; the home last
ADMIN_FROZEN=(.config/systemd .local/share/systemd .local/share/flatpak .config .local/share .local)
# known places that run code; already there = writable: warned, look and remove by hand
ADMIN_CODE_DIRS=(.config/systemd/user .local/share/systemd/user .config/git .config/environment.d
                 .local/share/bash-completion .local/share/flatpak/exports)
admin_home_lock() {
  local a=$1 home grp src f rel n=0
  home=$(user_home "$a")
  grp=$(id -gn "$a")
  [[ $home == /?* && -d $home && ! -L $home ]] || { warn "admin home '$home' not found - lock skipped"; return 0; }
  if ! command -v chattr >/dev/null || ! command -v lsattr >/dev/null; then
    warn "no chattr / lsattr - admin home lock skipped"; return 0
  fi
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/accounts"
  for f in "${ADMIN_RC[@]}"; do
    [[ -f $src/admin.$f ]] || { warn "missing $src/admin.$f - admin home lock skipped"; return 0; }
  done

  # unlock what an earlier run locked; locked again below (change = not locked before)
  local -A was_locked=()
  for rel in "${ADMIN_RC[@]/#/.}" "${ADMIN_FROZEN[@]}" .; do
    f=$home/$rel
    if immutable "$f"; then was_locked[$rel]=1; chattr -i -- "$f" || die "chattr -i $f failed"; fi
  done

  for f in "${ADMIN_RC[@]}"; do
    if [[ -f $home/.$f && ! -L $home/.$f ]] && cmp -s "$src/admin.$f" "$home/.$f"; then continue; fi
    backup "$home/.$f"
    install -m 0640 -o "$a" -g "$grp" "$src/admin.$f" "$home/.$f"    # replaces a link too
    restorecon -F "$home/.$f" 2>/dev/null || true
    log "$home/.$f <- accounts/admin.$f"; n=$((n + 1)); changed "$home/.$f"
  done
  set_owner_mode "$a:$grp" 0640 "${ADMIN_RC[@]/#/$home/.}"
  (( n )) || log "admin shell start files: no change"

  for rel in "${ADMIN_GONE[@]}"; do
    f=$home/$rel
    [[ -f $f || -L $f ]] || continue
    if immutable "$f"; then chattr -i -- "$f" || die "chattr -i $f failed"; fi
    backup "$f"
    rm -f -- "$f"
    warn "removed $f (read at shell start; copy in $BACKUP_ROOT)"; changed "removed $f"
  done
  # history: bash writes it at logout, it cannot create it once the home is locked
  if [[ ! -e $home/.bash_history ]]; then
    install -m 0600 -o "$a" -g "$grp" /dev/null "$home/.bash_history"; changed "$home/.bash_history"
  fi

  for f in "${ADMIN_RC[@]}"; do
    if chattr +i -- "$home/.$f"; then
      [[ -n ${was_locked[.$f]:-} ]] || changed "chattr +i $home/.$f"
    else
      warn "chattr +i $home/.$f failed (filesystem without it?)"
    fi
  done
  for rel in "${ADMIN_FROZEN[@]}" .; do
    f=$home/$rel
    if [[ -L $f ]]; then warn "$f is a link: not locked, look at it"; continue; fi
    [[ -d $f ]] || continue
    if chattr +i -- "$f"; then
      [[ -n ${was_locked[$rel]:-} ]] || changed "chattr +i $f"
    else
      warn "chattr +i $f failed"
    fi
  done
  for rel in "${ADMIN_CODE_DIRS[@]}"; do
    if [[ -e $home/$rel || -L $home/$rel ]]; then
      warn "$home/$rel exists and stays writable (runs code): look, remove by hand"
    fi
  done
  log "admin home: shell start files from accounts/ (PATH without home dirs), immutable;"
  log "  nothing new at the top of $home, .config, .local, .local/share, systemd / flatpak dirs (sudo chattr -i to change)"
}

## Not CIS as a rule, CIS Controls v8.1 5.4 / NIST SP 800-53 AC-6(2) / NSA-CISA AA23-278A #2:
## admin work from an account used for nothing else. ADMIN_USER: wheel, text console only
## (hidden from GDM, GDM login refused). DAILY_USER: GNOME, browsers, no sudo.
## Run 1 (any sudo user): admin account + GDM + homes + admin home lock (admin_home_lock,
## both runs). Its password is set by hand on a text console. Run 2 from the admin itself (its sudo is the proof it works): the daily
## user leaves wheel, the Mullvad group and sectop's reader group. Never the other way: root is locked, a daily
## user out of wheel before the admin's sudo works = no sudo left.
sec_accounts() {
  local a=$ADMIN_USER d=$DAILY_USER as f h pam=/etc/pam.d/gdm-password g
  local line="auth       requisite   pam_succeed_if.so user != ${ADMIN_USER} quiet_success"
  if [[ -z $a || -z $d ]]; then log "ADMIN_USER / DAILY_USER empty: one account, nothing to do"; return 0; fi
  for f in "$a" "$d"; do
    [[ $f =~ ^[a-z_][a-z0-9_-]{0,31}$ && $f != root ]] || { warn "bad user name '$f' - skipped"; return 0; }
  done
  [[ $a != "$d" ]] || { warn "ADMIN_USER = DAILY_USER - skipped"; return 0; }
  id "$d" >/dev/null 2>&1 || { warn "no daily user $d - skipped"; return 0; }

  # --- admin account: wheel, own group, bash
  if id "$a" >/dev/null 2>&1; then
    in_group "$a" wheel || { usermod -aG wheel "$a"; log "$a added to wheel"; changed "$a in wheel"; }
    log "admin $a: $(id "$a")"
  else
    useradd -m -U -G wheel -s /bin/bash -c "admin (text console)" "$a"
    log "admin $a created (wheel, password locked until set)"; changed "user $a"
  fi
  as=$(passwd -S "$a" 2>/dev/null | awk '{print $2}')
  if [[ $as != P && $as != PS ]]; then
    warn "$a has no password: on a text console (Ctrl+Alt+F3), as $d: sudo passwd $a"
    warn "  never type the admin password inside the GNOME session"
  fi

  # --- GDM: not listed, login refused (text console only)
  f=/var/lib/AccountsService/users/$a
  if [[ -f $f ]] && grep -qx 'SystemAccount=true' "$f"; then
    log "$f: SystemAccount=true"
  elif [[ -f $f ]]; then
    backup "$f"
    if grep -qx '\[User\]' "$f"; then sed -i '/^\[User\]$/a SystemAccount=true' "$f"
    else printf '[User]\nSystemAccount=true\n' >> "$f"; fi
    chmod 0600 "$f"; restorecon -F "$f" 2>/dev/null || true
    log "$f: SystemAccount=true added (GDM list: after a reboot)"; changed "$f SystemAccount=true"
  else
    printf '[User]\nSystemAccount=true\n' | write_file "$f" 0600
    log "GDM list: $a hidden after a reboot"
  fi
  if grep -qE "^auth[[:space:]]+requisite[[:space:]]+pam_succeed_if\.so[[:space:]]+user[[:space:]]+!=[[:space:]]+$a([[:space:]]|$)" "$pam" 2>/dev/null; then
    log "$pam: $a refused"
  elif [[ -f $pam ]]; then
    backup "$pam"
    sed -i "1i $line" "$pam"
    restorecon -F "$pam" 2>/dev/null || true
    log "$pam: line 1 refuses $a (GDM password login)"; changed "$pam refuses $a"
  else
    warn "$pam missing (no GDM?) - GDM line skipped"
  fi

  # --- homes: owner only (the admin's may be locked from an earlier run: unlocked for
  # chmod, locked again by admin_home_lock). 710 with only sectop's home watch in the ACL
  # (homelock section: x, so it can reach the start places) counts as owner only
  for f in "$a" "$d"; do
    h=$(user_home "$f")
    if ! home_owner_only "$h"; then
      if immutable "$h"; then chattr -i -- "$h"; fi
      chmod 0700 "$h"; log "home of $f -> 0700"; changed "$h mode 0700"
    else
      log "home of $f: 0700"
    fi
  done
  admin_home_lock "$a"
  [[ $(passwd -S root 2>/dev/null | awk '{print $2}') == L* ]] || warn "root password not locked"

  # --- run 2: only from the admin (sudo from it works = safe to take the daily user's)
  if [[ ${SUDO_USER:-} == "$a" && $as != P && $as != PS ]]; then
    warn "run 2 needs the admin's password set first: daily user keeps wheel"; return 0
  fi
  if [[ ${SUDO_USER:-} != "$a" ]]; then
    log "next: log in as $a on a text console (Ctrl+Alt+F3), sudo -v, then there:"
    log "  sudo ADMIN_USER=$a DAILY_USER=$d ./harden-workstation.sh accounts"
    log "  (takes wheel, ${MULLVAD_SOCKET_GROUP:-the Mullvad group} and sectop from $d)"
    return 0
  fi
  for g in wheel ${MULLVAD_SOCKET_GROUP:+"$MULLVAD_SOCKET_GROUP"}; do
    getent group "$g" >/dev/null || continue
    if [[ $g != wheel ]] && ! in_group "$a" "$g"; then
      usermod -aG "$g" "$a"; log "$a added to $g"; changed "$a in $g"
    fi
    if in_group "$d" "$g"; then
      gpasswd -d "$d" "$g" >/dev/null; log "$d removed from $g"; changed "$d out of $g"
    fi
  done
  # sectop's reader group: the daily user runs only the user helper (install.sh warns,
  # sysusers never removes a member). Found 2026-11-06: still a member after the split
  if getent group sectop >/dev/null && in_group "$d" sectop; then
    gpasswd -d "$d" sectop >/dev/null; log "$d removed from sectop"; changed "$d out of sectop"
  fi

  log "$d: log out (or reboot): running processes keep the old groups"
  log "sectop: from $a: sudo ./install.sh --desktop-user $d"
  log "check: sudo tools/check-accounts.sh $a $d   (0 FAIL)"
}

## polkit: packaged rules give wheel YES without a password for package installs, firewall and
## network changes, and the default policy gives the active session more than it needs
## (udisks loop-setup / modify-device: the CVE-2025-6019 path). Default deny for the daily
## user, admin password every time for wheel: polkit/10-local-allowlist.rules, read before
## the packaged rules, + zz-local-deny.rules, read last.
sec_polkit() {
  local src f d=/etc/polkit-1/rules.d tmp
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/polkit"
  if [[ -z $ADMIN_USER || -z $DAILY_USER ]]; then
    log "ADMIN_USER / DAILY_USER empty: one account, nothing to do"; return 0
  fi
  [[ $DAILY_USER =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || { warn "DAILY_USER: name not usable - skipped"; return 0; }
  # the daily user still in wheel: the list would take the only admin's rights
  if [[ $ADMIN_USER == "$DAILY_USER" ]] || in_wheel "$DAILY_USER" || ! in_wheel "$ADMIN_USER"; then
    warn "the admin must be in wheel, the daily user not (accounts section first) - skipped"; return 0
  fi
  for f in 10-local-allowlist.rules zz-local-deny.rules; do
    [[ -f $src/$f ]] || die "$src/$f missing (run from the repo)"
  done
  for f in zz-local-deny.rules 10-local-allowlist.rules; do
    tmp=$(mktemp)
    sed "s/@DAILY@/$DAILY_USER/g" "$src/$f" > "$tmp"
    write_file "$d/$f" 0644 < "$tmp"
    rm -f "$tmp"
  done
}
in_wheel() { [[ " $(id -nG "$1" 2>/dev/null) " == *" wheel "* ]]; }

sec_services() {
  mask_units rpcbind.socket rpcbind.service nfs-server.service
  # passim (fwupd's local caching server, Fedora image): shares firmware files on the LAN and
  # needs avahi; with avahi masked it only fails at each boot. fwupd works without it.
  if [[ $DISABLE_AVAHI == yes ]]; then
    mask_units avahi-daemon.socket avahi-daemon.service passim.service
  fi
  if [[ $DISABLE_BLUETOOTH == yes ]]; then
    mask_units bluetooth.service
  fi
  # mpris-proxy (bluez user unit, on for every user): media keys of a Bluetooth headset;
  # nothing to do while bluetooth.service is off (DISABLE_BLUETOOTH, or turned off by hand).
  # Masked for every user (a user cannot enable it)
  if [[ $DISABLE_BLUETOOTH == yes || $(unit_state bluetooth.service) != enabled ]] &&
     [[ -n $(systemctl --global cat mpris-proxy.service 2>/dev/null | head -n 1) ]] &&
     [[ $(systemctl --global is-enabled mpris-proxy.service 2>/dev/null || true) != masked* ]]; then
    if systemctl --global mask mpris-proxy.service >/dev/null 2>&1; then
      log "mpris-proxy.service (user unit) masked for every user (running ones stop at logout)"
      changed "masked mpris-proxy.service (global)"
    else warn "could not mask mpris-proxy.service globally"; fi
  fi
  # CIS 2.1 (print server not in use): no printer here; cups-browsed adds printers it finds
  # on the network (CVE-2024-47176 chain: remote code as lp). The packages stay in the image.
  if [[ $PRINTING == off ]]; then
    mask_units cups-browsed.service cups.path cups.socket cups.service
  fi
  # nftables.service must NOT be stopped live: its stop action flushes the whole
  # ruleset (firewalld, hostfw, Mullvad kill switch). Disable + mask only.
  if unit_exists nftables.service && [[ $(unit_state nftables.service) != masked* ]]; then
    systemctl disable nftables.service >/dev/null 2>&1 || true
    if systemctl mask nftables.service >/dev/null 2>&1; then
      log "nftables.service masked (firewalld manages nftables)"; changed "masked nftables.service"
    else
      warn "could not mask nftables.service"
    fi
  fi
}

## CIS Controls v8.1 4.8 (uninstall or disable unnecessary services): guest agents for VMware, VirtualBox
## and SPICE are in Fedora's base image for when it runs as a VM. On real hardware they do
## nothing useful, but they bring a setuid root program (vmware-user-suid-wrapper) and agents
## started at every login. Removed from the image with rpm-ostree (new deployment, next boot),
## only packages nothing else needs. Their setuid files leave the audit rules in the same go
## (55-privileged.rules, loaded at that boot): rules and programs match after one reboot.
## UNUSED_PACKAGES: other image packages nobody here uses, removed the same way.
## Way back: rpm-ostree override reset <package>, then audit-rules after the reboot.
sec_guesttools() {
  local p f virt removed rules=/etc/audit/rules.d/55-privileged.rules tmp
  local -a pkgs=() cand=() want=() req=() caps=() gone=() other=() dropped=()

  pkgs=("${UNUSED_PACKAGES[@]}")
  virt=$(systemd-detect-virt 2>/dev/null || true)
  if (( ${#GUEST_TOOLS[@]} == 0 )); then log "GUEST_TOOLS empty: guest tools kept"
  elif [[ -n $virt && $virt != none ]]; then warn "this machine is a VM ($virt): guest tools kept"
  else pkgs+=("${GUEST_TOOLS[@]}"); fi
  (( ${#pkgs[@]} )) || return 0
  command -v rpm-ostree >/dev/null || { warn "no rpm-ostree: remove ${pkgs[*]} with your package manager"; return 0; }

  # removals already asked for (default deployment: the next boot, or the booted one)
  removed=" $( { rpm-ostree status --json 2>/dev/null | python3 -I -c '
import json, sys
d = json.load(sys.stdin)["deployments"][0]
print(" ".join(d.get("requested-base-removals", [])))' 2>/dev/null; } || true) "
  for p in "${pkgs[@]}"; do
    if [[ $removed == *" $p "* ]]; then log "$p: removal already in the image"
    elif rpm -q "$p" >/dev/null 2>&1; then cand+=("$p")
    else log "$p: not installed"; fi
  done
  (( ${#cand[@]} )) || return 0

  # nothing outside this list may need a package (its name or anything it provides)
  for p in "${cand[@]}"; do
    mapfile -t caps < <(rpm -q --provides "$p" | awk '{ print $1 }' | sort -u)
    mapfile -t req < <(rpm -q --qf '%{NAME}\n' --whatrequires "$p" "${caps[@]}" 2>/dev/null |
                       grep -v '^no package requires' | sort -u)
    other=()
    for f in "${req[@]}"; do
      [[ " ${cand[*]} " == *" $f "* ]] || other+=("$f")
    done
    if (( ${#other[@]} )); then warn "$p kept: needed by ${other[*]}"; else want+=("$p"); fi
  done
  (( ${#want[@]} )) || return 0

  # their setuid / setgid files (still on disk until the reboot). Files only: rpm -ql also
  # lists links to them (/usr/bin/vmware-user, /usr/lib/.build-id/...), and -u / -g follow
  # links; the privileged rules have files only (find -type f, audit-rules section)
  for p in "${want[@]}"; do
    while IFS= read -r f; do
      if [[ -f $f && ! -L $f && ( -u $f || -g $f ) ]]; then gone+=("$f"); fi
    done < <(rpm -ql "$p" 2>/dev/null)
  done

  if ! rpm-ostree override remove "${want[@]}" >/dev/null; then
    warn "rpm-ostree override remove ${want[*]} failed: nothing changed"; return 0
  fi
  log "removed from the image, gone at the next boot: ${want[*]}"
  log "way back: rpm-ostree override reset ${want[*]} (then reboot)"
  changed "rpm-ostree override remove ${want[*]}"
  if (( ${#gone[@]} )); then log "setuid / setgid files with them: ${gone[*]}"; fi

  if (( ${#gone[@]} )) && [[ -f $rules ]]; then
    # rules that really go: a file of the list with a path= rule in the file
    for f in "${gone[@]}"; do
      if awk -v p="path=$f" '{ for (i = 1; i <= NF; i++) if ($i == p) { found = 1; exit } }
                            END { exit !found }' "$rules"; then
        dropped+=("$f")
      fi
    done
    if (( ${#dropped[@]} )); then
      tmp=$(mktemp)
      awk -v list="${dropped[*]}" '
        BEGIN { n = split(list, g, " "); for (i = 1; i <= n; i++) drop["path=" g[i]] = 1 }
        { for (i = 1; i <= NF; i++) if ($i in drop) next; print }' "$rules" > "$tmp"
      write_file "$rules" 0640 < "$tmp"
      rm -f "$tmp"
      log "audit: $(grep -c -- '-k privileged' "$rules") privileged rules from the next boot (rules dropped: ${dropped[*]})"
    else
      log "audit: no privileged rule for those files (nothing to drop)"
    fi
  fi
}

## CIS: loopback traffic (firewalld): lo in zone trusted, 127.0.0.1 / ::1 as source only
## toward themselves. Permanent config, then a firewalld reload (own table only: hostfw,
## Mullvad and kvmlan tables stay).
sec_loopback() {
  local r
  local -a rules=('rule family="ipv4" source address="127.0.0.1" destination not address="127.0.0.1" drop'
                  'rule family="ipv6" source address="::1" destination not address="::1" drop')
  command -v firewall-cmd >/dev/null || { warn "no firewall-cmd - skipped"; return 0; }
  if firewall-cmd --permanent --zone=trusted --query-interface=lo >/dev/null 2>&1; then
    log "lo already in zone trusted"
  else
    firewall-cmd --permanent --zone=trusted --add-interface=lo >/dev/null
    log "lo -> zone trusted"; changed "firewalld: lo in zone trusted"
  fi
  for r in "${rules[@]}"; do
    if firewall-cmd --permanent --zone=trusted --query-rich-rule="$r" >/dev/null 2>&1; then
      log "rich rule there: $r"
    else
      firewall-cmd --permanent --zone=trusted --add-rich-rule="$r" >/dev/null
      log "rich rule: $r"; changed "firewalld: trusted rich rule $r"
    fi
  done
  if (( $(section_changes) )); then
    if firewall-cmd --reload >/dev/null; then log "firewalld reloaded"; else warn "firewall-cmd --reload failed"; fi
  fi
}

sec_cron() {
  local f
  for f in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.yearly; do
    [[ -e $f ]] || continue
    if [[ $(stat -c %U:%G "$f") != root:root ]]; then chown root:root "$f"; changed "$f owner root:root"; fi
    if (( 8#$(stat -c %a "$f") & 8#077 )); then chmod og-rwx "$f"; changed "$f og-rwx"; fi
  done
  # the dirs were back at the image mode 0755 on 2026-11-09 (crontab kept 0600): tmpfiles
  # sets the modes again at every boot ("z": existing paths only)
  write_file /etc/tmpfiles.d/90-cis-cron.conf 0644 <<'EOF'
z /etc/crontab      0600 root root -
z /etc/cron.d       0700 root root -
z /etc/cron.hourly  0700 root root -
z /etc/cron.daily   0700 root root -
z /etc/cron.weekly  0700 root root -
z /etc/cron.monthly 0700 root root -
z /etc/cron.yearly  0700 root root -
EOF
  if [[ -e /etc/cron.deny ]]; then backup /etc/cron.deny; rm -f /etc/cron.deny; changed "removed /etc/cron.deny"; fi
  if [[ -n $TARGET_USER ]]; then
    printf 'root\n%s\n' "$TARGET_USER" | write_file /etc/cron.allow 0640
  else
    echo root | write_file /etc/cron.allow 0640
  fi
  echo root | write_file /etc/at.allow 0640
  log "cron/at access limited to cron.allow / at.allow"
}

# sshd: CIS 5.1 values in a drop-in read before Fedora's 50-redhat.conf (first value wins).
# Also when the server is off: a server turned on later by hand starts with them.
# systemd >= 256 (systemd-ssh-generator) binds sshd to a local AF_UNIX socket,
# /run/ssh-unix-local/socket, whenever the sshd binary is installed, even with sshd.service
# masked (host 2026-11-24: active, mode 0666 = every local user, password login on).
# That is a login path from the daily session to any account, the admin included, and
# local access to sshd's pre-auth code. Off for good: kernel arg systemd.ssh_auto=no (the
# generator binds nothing, next boot) + the generated sockets masked (now).
SSHD_CONF=/etc/ssh/sshd_config.d/40-cis.conf
SSH_GROUP=sshusers
SSH_GEN_SOCKETS=(sshd-unix-local.socket sshd-vsock.socket)

# have_sshd: the sshd binary is installed (tests replace it)
have_sshd() { command -v sshd >/dev/null; }

# ssh_key_members: members of SSH_GROUP with at least one key in ~/.ssh/authorized_keys
ssh_key_members() {
  local m home f
  local -a keyed=()
  for m in $(getent group "$SSH_GROUP" | cut -d: -f4 | tr ',' ' '); do
    home=$(user_home "$m")
    f="$home/.ssh/authorized_keys"
    if [[ -n $home && -f $f ]] && awk '!/^[[:space:]]*#/ && /(^|[ ,"])(ssh-[a-z0-9-]+|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+) +AAAA/ { f = 1 }
                                         END { exit !f }' "$f"; then
      keyed+=("$m")
    fi
  done
  echo "${keyed[*]}"
}

sec_sshd() {
  write_file "$SSHD_CONF" 0600 <<'EOF'
# Loaded before Fedora's 50-redhat.conf, so these values win.
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowGroups sshusers
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no
GSSAPIAuthentication no
DisableForwarding yes
X11Forwarding no
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
PermitTunnel no
LogLevel VERBOSE
MaxAuthTries 3
MaxSessions 10
MaxStartups 10:30:60
LoginGraceTime 60
ClientAliveInterval 15
ClientAliveCountMax 3
EOF
  if have_sshd && compgen -G '/etc/ssh/ssh_host_*_key' >/dev/null; then
    if ! sshd -t; then
      rm -f "$SSHD_CONF"
      warn "sshd -t failed - removed $SSHD_CONF"; changed "removed $SSHD_CONF"
    fi
  fi
  # systemd's own SSH sockets: never wanted here, server on or off
  if have_sshd; then
    add_karg systemd.ssh_auto=no
    mask_units "${SSH_GEN_SOCKETS[@]}"
  fi
  # Only the SSH *server* is affected; the ssh client (outgoing connections) is untouched.
  if [[ $SSH_SERVER == off ]]; then
    mask_units sshd.socket sshd.service
    return 0
  fi
  if ! getent group "$SSH_GROUP" >/dev/null; then
    groupadd -r "$SSH_GROUP"; log "group $SSH_GROUP made (empty)"; changed "group $SSH_GROUP"
  fi
  local members
  members=$(ssh_key_members)
  if [[ -z $members ]]; then
    mask_units sshd.socket sshd.service
    warn "SSH_SERVER=on refused: no member of $SSH_GROUP has a key in ~/.ssh/authorized_keys - sshd stays masked"
    warn "  add one: sudo gpasswd -a <user> $SSH_GROUP; the user's public key into ~/.ssh/authorized_keys; run sshd again"
    return 0
  fi
  log "SSH server allowed for $SSH_GROUP (keys: $members); start it: sudo systemctl unmask --now sshd.service; sudo systemctl enable --now sshd.service"
}

sec_auditd() {
  local f=/etc/audit/auditd.conf
  set_kv "$f" disk_error_action SYSLOG
  set_kv "$f" space_left_action SYSLOG
  set_kv "$f" admin_space_left_action SUSPEND
  set_kv "$f" disk_full_action SUSPEND
  # ROTATE, not CIS KEEP_LOGS: KEEP_LOGS has no limit and /var also holds /var/home.
  # Ring 40 x 32 MiB = 1280 MiB: >= 1 week of records at the worst rate estimated
  # 2026-10-20 (sectop polling as root every 6 s). DISA STIG RHEL 9 V-258155.
  set_kv "$f" max_log_file_action ROTATE
  set_kv "$f" max_log_file 32
  set_kv "$f" num_logs 40
  set_mode 0640 "$f"
  if (( $(section_changes) == 0 )); then log "$f: no change"; return 0; fi
  if auditctl --signal reload >/dev/null 2>&1; then log "auditd configuration reloaded"; else warn "reload auditd manually or reboot"; fi
}

# Audit rule text in the form scap-security-guide's checks match (review 2026-11-17;
# checked against scap-security-guide 0.1.82): the same rules as before in another text.
# - path rules once per arch (b32 + b64): a path rule without arch matched both, so the
#   events stay the same, `auditctl -l` lists two lines where it had one
# - folder watches with a trailing slash: auditctl trims it, the kernel gets the same rule
# - user_emulation: -S before -C
# Not in the scanner's form on purpose (docs/deviations.md, scanner false positives):
# sethostname / setdomainname from every caller (the scanner wants login users only),
# no extra watch on /etc/NetworkManager/system-connections/ (the folder watch covers it).

# path_rule <path> <key>: <path> run by a login user, one rule per arch
path_rule() {
  local a
  for a in b32 b64; do
    printf -- '-a always,exit -F arch=%s -F path=%s -F perm=x -F auid>=1000 -F auid!=unset -k %s\n' "$a" "$1" "$2"
  done
}

# rules_cis: content of 50-cis-workstation.rules
rules_cis() {
  cat <<'EOF'
## =====================================================================
## CIS L2 workstation audit rules. Syscall and path rules list both
## arches; file and folder watches (-w) cover 32-bit and 64-bit programs.
## =====================================================================

## ---- Time changes (chronyd excluded: it adjusts the clock all the time) ----
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F subj_type!=chronyd_t -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -F subj_type!=chronyd_t -k time-change
-w /etc/localtime -p wa -k time-change

## ---- Hostname and network environment ----
## sethostname / setdomainname from every caller: systemd-hostnamed (hostnamectl,
## NetworkManager) has no login uid
-a always,exit -F arch=b64 -S sethostname,setdomainname -k system-locale
-a always,exit -F arch=b32 -S sethostname,setdomainname -k system-locale
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/hostname -p wa -k system-locale
## old network-scripts file (CIS); on Fedora 44 made by the installer
-w /etc/sysconfig/network -p wa -k system-locale
## the whole folder, profiles in system-connections/ too
-w /etc/NetworkManager -p wa -k system-locale

## ---- SELinux policy ----
-w /etc/selinux/ -p wa -k MAC-policy
-w /usr/share/selinux/ -p wa -k MAC-policy
-w /var/lib/selinux/ -p wa -k MAC-policy

## ---- Users, groups, authentication ----
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/nsswitch.conf -p wa -k identity
-w /etc/pam.conf -p wa -k identity
-w /etc/pam.d/ -p wa -k identity

## ---- sudo ----
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /var/log/sudo.log -p wa -k sudo_log_file

## ---- Logins and sessions ----
-w /var/log/faillock -p wa -k logins
-w /var/log/lastlog -p wa -k logins
-w /var/lib/lastlog -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session

## ---- Programs run with another user's privileges (setuid) ----
-a always,exit -F arch=b64 -S execve -C euid!=uid -F auid!=unset -k user_emulation
-a always,exit -F arch=b32 -S execve -C euid!=uid -F auid!=unset -k user_emulation

## ---- Commands you run as root through sudo ----
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k root_cmds
-a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k root_cmds

## ---- Permission / account tools ----
## usermod under /usr/sbin: Fedora 42+ makes /usr/sbin a link to bin, the kernel
## follows a link in the folder part of a path rule
EOF
  path_rule /usr/bin/chcon perm_chng
  path_rule /usr/bin/setfacl perm_chng
  path_rule /usr/bin/chacl perm_chng
  path_rule /usr/sbin/usermod usermod
  cat <<'EOF'

## ---- Kernel modules (every load, including by system daemons) ----
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k kernel_modules
EOF
  path_rule /usr/bin/kmod kernel_modules
  cat <<'EOF'

## ---- Mounts by real users (copying to media) ----
## Flatpak (bubblewrap) and rootless podman mount on every app/container start,
## so expect a burst of events per launch.
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -k mounts
EOF
}

# rules_privileged [dir]: content of 55-privileged.rules, one rule per arch for every
# setuid / setgid file under <dir> (default /usr, one file system; tests pass a temp dir).
# The same code as at boot (audit/audit-privileged-sync, review 2026-11-17).
# shellcheck disable=SC2120
rules_privileged() {
  "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/audit/audit-privileged-sync" --print "${1:-/usr}"
}

sec_audit_rules() {
  local d=/etc/audit/rules.d c0 src priv sync=/usr/local/sbin/audit-privileged-sync
  local unit=/etc/systemd/system/audit-privileged-sync.service
  # The earlier 50-watch.rules used b64-only rules, which miss 32-bit programs (Steam).
  if [[ -e $d/50-watch.rules ]]; then
    backup "$d/50-watch.rules"; rm -f "$d/50-watch.rules"; log "removed old 50-watch.rules (backed up)"
    changed "removed $d/50-watch.rules"
  fi

  write_file "$d/01-continue.rules" 0640 <<'EOF'
## Keep loading the remaining rules if one fails (e.g. a path that does not exist yet)
-c
EOF

  if [[ ! -e /usr/sbin/usermod ]]; then
    warn "no /usr/sbin/usermod: the usermod rule watches nothing here (/usr/sbin not a link to bin?)"
  fi
  rules_cis | write_file "$d/50-cis-workstation.rules" 0640
  # setuid / setgid list: written now and again at every boot, before audit-rules.service
  # (the list follows the booted image: updates add and drop programs). Root-owned copy
  # of the generator, no input from a home; a failed scan keeps the old file.
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/audit"
  [[ -f $src/audit-privileged-sync && -f $src/audit-privileged-sync.service ]] ||
    die "$src/audit-privileged-sync(.service) missing (run from the repo)"
  c0=$(section_changes)
  write_file "$sync" 0755 < "$src/audit-privileged-sync"
  write_file "$unit" 0644 < "$src/audit-privileged-sync.service"
  (( $(section_changes) == c0 )) || systemctl daemon-reload
  enable_unit audit-privileged-sync.service ||
    warn "enable audit-privileged-sync.service failed: the list is written now, not at boot"
  # into a variable first: a failed scan stops the run before the file is touched
  priv=$(rules_privileged)
  [[ $priv == *"-k privileged"* ]] || die "no setuid / setgid program found under /usr: 55-privileged.rules kept"
  printf '%s\n' "$priv" | write_file "$d/55-privileged.rules" 0640

  if [[ $ENABLE_NOISY_AUDIT == yes ]]; then
    write_file "$d/60-cis-noisy.rules" 0640 <<'EOF'
## Permission changes
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,fchmodat2 -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat,fchmodat2 -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
## File deletion / rename
-a always,exit -F arch=b64 -S rename,unlink,unlinkat,renameat,renameat2 -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b32 -S rename,unlink,unlinkat,renameat,renameat2 -F auid>=1000 -F auid!=unset -k delete
## Denied file access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
EOF
  fi

  # -e 2 (DISA STIG RHEL 9 V-258229): no rule change and no `auditctl -e 0` until
  # reboot, root included. augenrules puts -e last, after every other file.
  if [[ $MAKE_AUDIT_IMMUTABLE == yes ]]; then
    printf '## Lock audit rules until reboot\n-e 2\n' | write_file "$d/99-finalize.rules" 0640
  elif [[ -e $d/99-finalize.rules ]]; then
    backup "$d/99-finalize.rules"; rm -f "$d/99-finalize.rules"; log "removed 99-finalize.rules (unlocked from the next boot)"
    changed "removed $d/99-finalize.rules"
  fi

  # Not CIS (2026-11-16): io_uring is off for everyone (sysctl section), so every
  # io_uring_setup call fails with EPERM: a program that wants it, or a probe.
  write_file "$d/70-io-uring.rules" 0640 <<'EOF'
## io_uring_setup, not CIS. kernel.io_uring_disabled = 2 (sysctl section): every call
## fails (EPERM), so every event is a refused try.
-a always,exit -F arch=b64 -S io_uring_setup -k io-uring
-a always,exit -F arch=b32 -S io_uring_setup -k io-uring
EOF

  # Not CIS (my design, 2026-11-01): who opens an AF_ALG socket (family 38). Measured
  # before the kargs section blocked it; after it, every try fails (EAFNOSUPPORT).
  write_file "$d/70-af-alg.rules" 0640 <<'EOF'
## AF_ALG sockets (kernel crypto API from user space), not CIS.
## With kernel arg initcall_blacklist=af_alg_init (kargs section) every try fails:
## a program that needs it, or a probe. 32-bit programs that call socketcall
## (old i386 glibc) are not matched by family; the kernel arg blocks them anyway.
-a always,exit -F arch=b64 -S socket -F a0=38 -k af-alg
-a always,exit -F arch=b32 -S socket -F a0=38 -k af-alg
EOF

  set_mode 0640 "$d"/*.rules
  audit_rules_load
}

# audit_rules_load: build /etc/audit/audit.rules from rules.d and load it, unless locked
audit_rules_load() {
  local n
  if [[ $(augenrules --check 2>&1) == *"No change"* ]]; then
    # audit.rules = rules.d: nothing to build, nothing to load
    (( $(section_changes) )) || log "audit rules: no change (rules.d = /etc/audit/audit.rules)"
    return 0
  fi
  if [[ $(auditctl -s | awk '$1 == "enabled" {print $2}') == 2 ]]; then
    # Locked (-e 2): the kernel refuses every change, and augenrules leaves audit.rules as
    # it is ("immutable mode - exiting with no changes", audit 4). At boot
    # audit-rules.service runs `augenrules --load`: audit.rules is built from rules.d, then
    # loaded. Nothing changes now, so no change is counted (2026-11-22, host: run 2 counted
    # audit.rules again).
    log "audit rules are locked (-e 2): rules.d differs from the loaded rules; it loads at the next boot (audit-rules.service builds audit.rules from it)"
    return 0
  fi
  if ! augenrules --load >/dev/null; then
    warn "augenrules reported an error - run: sudo augenrules --load"
  fi
  changed "/etc/audit/audit.rules (loaded)"
  n=$(auditctl -l | grep -vc '^No rules' || true)
  log "audit rules loaded in kernel: $n"
  if (( n < 40 )); then warn "fewer rules than expected - check the files in /etc/audit/rules.d"; fi
  if [[ $MAKE_AUDIT_IMMUTABLE == yes ]]; then log "audit rules locked now (-e 2): next change needs a reboot"; fi
}

sec_perms() {
  local home f u
  for f in /etc/audit/auditd.conf /etc/audit/audit.rules /etc/audit/rules.d/*.rules; do
    [[ -f $f ]] || continue
    if ! same_mode "$f" 0640; then chmod 0640 "$f"; changed "$f mode 0640"; fi
  done
  log "audit config files: 0640"

  # every file in /boot/grub2 (also the empty marker .grub2-blscfg-supported); tmpfiles sets
  # the known ones again at boot, after a bootloader update wrote them with 0644
  if [[ -d /boot/grub2 ]]; then
    while IFS= read -r -d '' f; do
      chmod go-rwx "$f"; log "$f: go-rwx"; changed "$f go-rwx"
    done < <(find /boot/grub2 -maxdepth 1 -type f -perm /0077 -print0)
  fi
  write_file /etc/tmpfiles.d/90-cis-grub.conf 0644 <<'EOF'
z /boot/grub2/grub.cfg                0600 root root -
z /boot/grub2/user.cfg                0600 root root -
z /boot/grub2/grubenv                 0600 root root -
z /boot/grub2/.grub2-blscfg-supported 0600 root root -
EOF

  for u in "$TARGET_USER" "$ADMIN_USER"; do          # the admin's home too (skel: 0644)
    [[ -n $u ]] && id "$u" >/dev/null 2>&1 || continue
    home=$(user_home "$u")
    # every dotfile in the home, not only shell rc (the scanner checks .gitconfig too);
    # immutable ones (the admin's shell files, accounts section) are 0640 already
    # chmod as the owner: chmod follows a link, and the home is the user's, so a file
    # swapped for a link after find would let root strip the bits of any file. As the
    # user, a link to a file of someone else fails (warning, nothing changed)
    while IFS= read -r -d '' f; do
      if immutable "$f"; then warn "$f: immutable, mode left (chattr -i first)"; continue; fi
      if runuser -u "$u" -- chmod g-wx,o-rwx -- "$f"; then changed "$f g-wx,o-rwx"
      else warn "$f: chmod as $u failed, mode left"; fi
    done < <(find "$home" -maxdepth 1 -type f -name '.*' -perm /0037 -print0)
    log "dotfiles in $home: 0740 or stricter"
  done
}

sec_mic() {
  local conf=/etc/wireplumber/wireplumber.conf.d/90-disable-mic.conf alsa_match
  local rule=$MIC_OLD_RULE
  # A device-level block (this udev rule: capture devices without the seat ACL, 2026-11-23)
  # broke the speakers on this laptop: the card profile opens capture with playback, the
  # speaker output went with it. WirePlumber only; the rule goes wherever it is left.
  if [[ -e $rule ]]; then
    backup "$rule"
    rm -f "$rule"
    udevadm control --reload
    log "removed $rule (capture ACL back at the next boot)"
    changed "removed $rule"
  fi
  case $MIC_DISABLE in
    internal) alsa_match='~alsa_input.pci-.*' ;;
    all)      alsa_match='~alsa_input.*' ;;
    *) log "microphones left enabled (MIC_DISABLE=$MIC_DISABLE)"; return 0 ;;
  esac
  {
    cat <<EOF
## Disable microphone capture in PipeWire/WirePlumber; speakers and headphones keep working.
## Undo: delete this file, then run (as your user):  systemctl --user restart wireplumber
monitor.alsa.rules = [
  {
    matches = [ { node.name = "${alsa_match}" } ]
    actions = { update-props = { node.disabled = true } }
  }
]
EOF
    if [[ $MIC_DISABLE == all ]]; then
      cat <<'EOF'
monitor.bluez.rules = [
  {
    matches = [ { node.name = "~bluez_input.*" } ]
    actions = { update-props = { node.disabled = true } }
  }
]
EOF
    fi
  } | write_file "$conf" 0644

  if (( $(section_changes) == 0 )); then
    :
  elif [[ -n $TARGET_USER ]] && systemctl --user -M "${TARGET_USER}@" restart wireplumber >/dev/null 2>&1; then
    log "WirePlumber restarted for $TARGET_USER"
  else
    warn "restart WirePlumber yourself (not with sudo): systemctl --user restart wireplumber"
  fi
}


# Not CIS: what a network I join can learn about this laptop. No real MAC, no hostname.
sec_netprivacy() {
  local ethmac v6 hook=/etc/NetworkManager/dispatcher.d/50-netprivacy src c0 nm_conf=0 res_conf=0
  case $MAC_MODE in
    random)      ethmac=random ;;
    stable-ssid) ethmac=stable ;;
    *) die "MAC_MODE must be random or stable-ssid" ;;
  esac
  case $UPLINK_IPV6 in
    off)  v6=disabled ;;
    keep) v6="" ;;
    *) die "UPLINK_IPV6 must be off or keep" ;;
  esac
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/netprivacy/nm-dispatcher/50-netprivacy"
  [[ -f $src ]] || die "$src missing (run from the repo)"
  c0=$(section_changes)
  write_file /etc/NetworkManager/conf.d/90-privacy.conf 0644 <<EOF
[main]
# DNS only from the tunnel: Mullvad puts its resolver on its own link in systemd-resolved
# (D-Bus SetLinkDNS), NetworkManager hands resolved none, from no network (DHCP, router
# advertisement, profile), a new one included. dns=none alone is not enough: with
# systemd-resolved=true (default) NetworkManager still sends the profile DNS to resolved.
# /etc/resolv.conf stays resolved's stub (dns=none = rc-manager unmanaged).
dns=none
systemd-resolved=false

# Defaults for profiles that leave these properties unset (NetworkManager.conf(5)).
# dhcp-send-hostname here is not used by NetworkManager 1.56.1 (tested 2026-10-27):
# set per profile below, plus a generic hostname for profiles made later.
# Read after Fedora's /usr/lib/NetworkManager/conf.d/22-wifi-mac-addr.conf
# (wifi.cloned-mac-address=stable-ssid): later files win.
[device.90-privacy]
wifi.scan-rand-mac-address=yes

[connection.90-privacy]
# MAC: never the real one (random = new one on every connect)
wifi.cloned-mac-address=${MAC_MODE}
ethernet.cloned-mac-address=${ethmac}
# DHCP: no hostname, ids from the current (cloned) MAC, not machine-id
ipv4.dhcp-send-hostname=false
ipv6.dhcp-send-hostname=false
ipv4.dhcp-client-id=mac
ipv6.dhcp-duid=ll
ipv6.ip6-privacy=2
EOF
  (( $(section_changes) == c0 )) || nm_conf=1
  # LLMNR / mDNS answer and announce the hostname on the LAN (avahi: services section)
  c0=$(section_changes)
  write_file /etc/systemd/resolved.conf.d/90-privacy.conf 0644 <<'EOF'
[Resolve]
LLMNR=no
MulticastDNS=no
EOF
  (( $(section_changes) == c0 )) || res_conf=1
  if (( nm_conf )); then
    if systemctl reload NetworkManager; then log "NetworkManager config reloaded"; else warn "reload NetworkManager failed - reboot"; fi
  fi
  # existing Wi-Fi / cable profiles, written in the profile:
  # - no hostname in DHCP
  # - no DNS servers (static or from DHCP): only the tunnel has one. With a server on the
  #   uplink, resolved falls back to it while the tunnel has none (connect / reconnect)
  #   and queries go out unencrypted (seen 2026-10-31, blocked by hostfw out_dns).
  #   ignore-auto-dns has no global default in NetworkManager.conf(5): per profile only
  #   (dns=none above already keeps them out of resolved: belt and braces).
  # - IPv6 off (UPLINK_IPV6=off): ipv6.method has no global default either. Fewer
  #   packets on the LAN (router solicitations, DHCPv6), no IPv6 address from it.
  # profiles: the fields before and after nmcli modify (same values = nothing changed);
  # the folder copied first, kept as backup only when a profile changed
  local uuid type n=0 m=0 before after snap
  local f=ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns,ipv4.dhcp-send-hostname,ipv6.dhcp-send-hostname,ipv6.method
  local -a v6arg=()
  [[ -z $v6 ]] || v6arg=(ipv6.method "$v6")
  snap=$(mktemp -d)
  cp -a /etc/NetworkManager/system-connections "$snap/"
  while IFS=: read -r uuid type; do
    case $type in 802-11-wireless|802-3-ethernet) ;; *) continue ;; esac
    before=$(nmcli -g "$f" connection show "$uuid" 2>/dev/null) || before="?"
    if nmcli connection modify "$uuid" ipv4.dhcp-send-hostname no ipv6.dhcp-send-hostname no \
         ipv4.dns "" ipv4.ignore-auto-dns yes ipv6.dns "" ipv6.ignore-auto-dns yes "${v6arg[@]}"; then
      n=$((n + 1))
      after=$(nmcli -g "$f" connection show "$uuid" 2>/dev/null) || after="??"
      if [[ $before != "$after" ]]; then m=$((m + 1)); changed "NetworkManager profile $uuid"; fi
    else
      warn "profile $uuid: not changed"
    fi
  done < <(nmcli -g UUID,TYPE connection show)
  if (( m )) && [[ ! -e $BACKUP_ROOT/etc/NetworkManager/system-connections ]]; then
    mkdir -p "$BACKUP_ROOT/etc/NetworkManager"
    cp -a "$snap/system-connections" "$BACKUP_ROOT/etc/NetworkManager/"
  fi
  rm -rf "$snap"
  log "no hostname in DHCP, no DNS servers${v6:+, IPv6 $v6} on $n Wi-Fi / cable profiles ($m changed)"
  # profiles made later (a new network): the same on their first connect (dispatcher hook,
  # input = profile uuid only). The hostname: the generic one covers the first DHCP.
  sed "s/^IPV6_METHOD=[a-z]*/IPV6_METHOD=${v6}/" "$src" | write_file "$hook" 0755
  # live connections: reapply after a change (no reconnect, same MAC and lease)
  local dev state
  if (( m || nm_conf )); then
    while IFS=: read -r dev type state; do
      case $type in wifi|ethernet) ;; *) continue ;; esac
      [[ $state == connected ]] || continue
      if nmcli device reapply "$dev" >/dev/null; then log "reapplied $dev"; else warn "reapply $dev failed - reconnect it"; fi
    done < <(nmcli -g DEVICE,TYPE,STATE device)
  fi
  # profiles made later send the hostname on their first connect (NetworkManager 1.56.1
  # ignores the global dhcp-send-hostname default): a generic hostname
  if [[ -n $GENERIC_HOSTNAME ]]; then
    if [[ $(hostnamectl hostname --static 2>/dev/null || true) != "$GENERIC_HOSTNAME" ]]; then
      hostnamectl set-hostname --static "$GENERIC_HOSTNAME"; changed "static hostname $GENERIC_HOSTNAME"
    fi
    if [[ -n $(hostnamectl hostname --pretty 2>/dev/null || true) ]]; then
      hostnamectl set-hostname --pretty ""   # pretty name = Bluetooth / GNOME device name
      changed "pretty hostname empty"
    fi
    # static "localhost" counts as unset: hostnamed then shows the distro fallback
    # ("fedora") as transient hostname. Same name as fallback (systemd.io ENVIRONMENT).
    c0=$(section_changes)
    write_file /etc/systemd/system/systemd-hostnamed.service.d/90-privacy.conf 0644 <<EOF
[Service]
Environment=SYSTEMD_DEFAULT_HOSTNAME=${GENERIC_HOSTNAME}
EOF
    if (( $(section_changes) != c0 )); then
      systemctl daemon-reload
      systemctl try-restart systemd-hostnamed.service || true
    fi
    # The initramfs comes with the image (no /etc/hostname in it): its systemd set the
    # fallback "fedora" for the first ~12 s of boot. The kernel hands KEY=value args it
    # does not know to PID 1 as environment, in the initramfs too (tested 2026-10-27).
    add_karg "SYSTEMD_DEFAULT_HOSTNAME=${GENERIC_HOSTNAME}"
    log "hostname: $GENERIC_HOSTNAME (log out and in: X11 apps keep the old name in Xauthority)"
  fi
  # reload, not restart: a restart drops the DNS servers Mullvad set on its link
  if (( res_conf )); then
    if systemctl reload systemd-resolved; then log "resolved config reloaded"; else warn "reload systemd-resolved failed - reboot"; fi
  fi
  (( nm_conf == 0 )) || log "new MAC on the next connect: reconnect Wi-Fi / cable, or reboot"

}

## Not CIS. Mullvad's early boot blocker: blocks all traffic before network-pre.target until
## the daemon takes over. The package enables it in its install script with systemctl enable,
## which rpm-ostree ignores in package scripts (src/libpriv/systemctl-wrapper.sh): off on
## Silverblue until enabled by hand. Enabled only, never started here: a start replaces the
## daemon's live rules, tunnel included. RemainAfterExit for the same reason: without it,
## "systemctl start mullvad-daemon" with the daemon already up runs the blocker again.
mullvad_early_block() {
  local u=mullvad-early-boot-blocking.service
  local d=${MULLVAD_EARLY_DROPIN:-/etc/systemd/system/$u.d/50-once.conf}
  if ! unit_exists "$u"; then
    warn "$u not found - early boot is covered by hostfw only"; return 0
  fi
  write_file "$d" 0644 <<'EOF'
## harden-workstation.sh mullvad: once per boot. A second run while the daemon is up would
## replace its rules and cut the tunnel.
[Service]
RemainAfterExit=yes
EOF
  systemctl daemon-reload
  if enable_unit "$u"; then log "$u enabled (works from the next boot)"
  else warn "$u: systemctl enable failed"; fi
}

## Not CIS. Mullvad management socket (/var/run/mullvad-vpn): any local user can
## connect, disconnect and change settings by default. MULLVAD_MANAGEMENT_SOCKET_GROUP
## limits it to one group (mullvadvpn-app README, environment variables).
sec_mullvad() {
  if ! unit_exists mullvad-daemon.service; then
    warn "mullvad-daemon.service not found - skipped"; return 0
  fi
  mullvad_early_block
  local dropin=/etc/systemd/system/mullvad-daemon.service.d/50-socket-group.conf
  local line="Environment=\"MULLVAD_MANAGEMENT_SOCKET_GROUP=${MULLVAD_SOCKET_GROUP}\""
  if [[ -z $MULLVAD_SOCKET_GROUP ]]; then
    log "MULLVAD_SOCKET_GROUP empty: any local user may use the Mullvad daemon"; return 0
  fi
  if ! getent group "$MULLVAD_SOCKET_GROUP" >/dev/null; then
    groupadd -r "$MULLVAD_SOCKET_GROUP"; changed "group $MULLVAD_SOCKET_GROUP"
  fi
  # socket = full daemon control: the admin when there is one (accounts section)
  local who=${ADMIN_USER:-$TARGET_USER}
  if [[ -n $ADMIN_USER ]] && ! id "$ADMIN_USER" >/dev/null 2>&1; then
    warn "no admin $ADMIN_USER yet (accounts section): group left as it is"; who=""
  fi
  if [[ -z $who ]]; then
    warn "no user: add the admin yourself: usermod -aG $MULLVAD_SOCKET_GROUP <user>"
  elif in_group "$who" "$MULLVAD_SOCKET_GROUP"; then
    log "$who already in $MULLVAD_SOCKET_GROUP"
  else
    usermod -aG "$MULLVAD_SOCKET_GROUP" "$who"
    log "$who added to $MULLVAD_SOCKET_GROUP (log out and in, then mullvad works again)"
    changed "$who in $MULLVAD_SOCKET_GROUP"
  fi
  if [[ -f $dropin ]] && grep -qxF "$line" "$dropin"; then
    log "$dropin already set"; return 0
  fi
  write_file "$dropin" 0644 <<EOF
## harden-workstation.sh mullvad: only group ${MULLVAD_SOCKET_GROUP} may use the
## management socket (mullvad CLI / GUI). Default without it: any local user.
[Service]
${line}
EOF
  systemctl daemon-reload
  # package unit: RestartKillSignal=SIGUSR1 = the daemon blocks all traffic before it
  # stops; auto-connect reconnects after the start
  if systemctl restart mullvad-daemon.service; then log "mullvad-daemon restarted"
  else warn "mullvad-daemon restart failed: systemctl status mullvad-daemon"; fi
}

## Not CIS. Mullvad with Allow LAN off also blocks the libvirt bridge: no DHCP lease in the
## VMs, host -> VM ssh refused (host 2026-11-04, Mullvad 2026.5, lockdown on). Allow LAN
## would open every private range on every network. Instead Mullvad's documented marks
## (ct mark 0xf41 + mark 0x6d6f6c65, "Split tunneling with Linux (advanced)") on host <-> VM
## packets of MULLVAD_VM_BRIDGES only, own table inet kvmlan: marks only, no accept / drop,
## Mullvad's own table not touched. Mark chains between -200 and 0 (Mullvad: lower leaks the
## tunnel address); here -100. Only a new host <-> VM connection marks its conntrack entry:
## packets the host sends about a forwarded VM flow (ICMP errors, resets) share that flow's
## entry, and a mark there sent the rest of the VM flow to the uplink (host 2026-12-20,
## hostfw rejected it). Forwarded VM traffic is never marked.
## Policy routing (kvmlan-route): from the bridges, Mullvad's tunnel table, then
## unreachable: VM internet only through the tunnel, refused at once while the tunnel is
## down, never the main table's default route (uplink). No "main suppress_prefixlength 0"
## rule of ours: Mullvad deletes rules by attributes and took ours for its own (host
## 2026-12-21). hostfw (forward) still decides what a VM may reach.
## firewalld zone libvirt still decides what a VM may reach on the host.
sec_kvmlan() {
  local nft=/etc/kvmlan.nft unit=/etc/systemd/system/kvmlan.service
  local route=/usr/local/sbin/kvmlan-route
  local br list="" rules unit_text lan route_text
  if (( ${#MULLVAD_VM_BRIDGES[@]} == 0 )); then
    log "MULLVAD_VM_BRIDGES empty: nothing to do (remove: docs/rollback.md)"; return 0
  fi
  if ! unit_exists mullvad-daemon.service; then
    warn "mullvad-daemon.service not found - skipped"; return 0
  fi
  for br in "${MULLVAD_VM_BRIDGES[@]}"; do
    [[ $br =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { warn "invalid bridge name '$br' - skipped"; return 0; }
    list+="${list:+, }\"$br\""
  done
  rules=$(cat <<EOF
#!/usr/sbin/nft -f
# harden-workstation.sh kvmlan: libvirt bridges outside Mullvad's LAN block.
# Marks only (no accept / drop): Mullvad's chains (priority 0) pass marked packets.
# https://mullvad.net/help/split-tunneling-with-linux-advanced
table inet kvmlan
delete table inet kvmlan

table inet kvmlan {
	# new = a connection between the host and a VM. A forwarded VM flow is never new
	# here: the host's ICMP errors / resets about it are not marked.
	chain kvm_in {
		type filter hook input priority -100; policy accept;
		iifname { $list } ct state new ct mark set 0x00000f41
		iifname { $list } ct mark 0x00000f41 meta mark set 0x6d6f6c65
	}
	chain kvm_out {
		type route hook output priority -100; policy accept;
		oifname { $list } ct state new ct mark set 0x00000f41
		oifname { $list } ct mark 0x00000f41 meta mark set 0x6d6f6c65
	}
}
EOF
)
  nft -c -f - <<<"$rules" || { warn "nft syntax check failed - nothing written"; return 0; }
  if [[ -f $nft ]] && [[ $(cat "$nft") == "$rules" ]]; then
    log "$nft up to date"
  else
    write_file "$nft" 0644 <<<"$rules"
  fi
  route_text=$(cat <<'EOF'
#!/bin/sh
# kvmlan-route (harden-workstation.sh kvmlan): VM internet only through the tunnel.
# Per bridge, after Mullvad's own rules, before the main table (32766):
#   32701  Mullvad's tunnel table (default dev wg0-mullvad while connected)
#   32702  unreachable (tunnel down: refused at once, never the uplink)
# No rule with "lookup main suppress_prefixlength 0": Mullvad removes its own rules by
# their attributes, not by priority, and took such a rule of ours for its own (host
# 2026-12-21, at a reconnect). Mullvad adds its rules without a priority: the kernel
# puts them just before the first rule after "local", i.e. before these.
# up <bridge>...: our rules (iif + these actions) removed first; down: removed.
# Only rules with iif at these priorities are touched, never Mullvad's.
set -u
IP=/usr/sbin/ip
TABLE=1836018789        # Mullvad's routing table (0x6d6f6c65)
fams() { echo -4; [ -e /proc/net/if_inet6 ] && echo -6; }
clear() {
  for fam in $(fams); do
    for br in $($IP "$fam" rule show pref 32701 2>/dev/null |
                sed -n "s/.* iif \([^ ]*\).* lookup $TABLE.*/\1/p"); do
      $IP "$fam" rule del pref 32701 iif "$br" lookup $TABLE
    done
    for br in $($IP "$fam" rule show pref 32702 2>/dev/null |
                sed -n 's/.* iif \([^ ]*\).* unreachable.*/\1/p'); do
      $IP "$fam" rule del pref 32702 iif "$br" unreachable
    done
  done
}
case ${1:-} in
  up)
    shift
    clear
    rc=0
    for br in "$@"; do
      $IP -4 rule add pref 32701 iif "$br" lookup $TABLE || rc=1
      $IP -4 rule add pref 32702 iif "$br" unreachable || rc=1
      [ -e /proc/net/if_inet6 ] || continue          # IPv6 off in the kernel
      $IP -6 rule add pref 32702 iif "$br" unreachable || rc=1
    done
    exit $rc ;;
  down) clear ;;
  *) echo "usage: kvmlan-route up <bridge>... | down" >&2; exit 2 ;;
esac
EOF
)
  write_file "$route" 0755 <<<"$route_text"
  unit_text=$(cat <<EOF
[Unit]
Description=kvmlan - libvirt bridges outside Mullvad's LAN block (nftables table inet kvmlan)
Documentation=https://mullvad.net/help/split-tunneling-with-linux-advanced
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
Conflicts=shutdown.target
# /usr/local is a link into /var: not there yet this early without this line (203/EXEC)
RequiresMountsFor=/var/usrlocal/sbin

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/kvmlan.nft
ExecStart=$route up ${MULLVAD_VM_BRIDGES[*]}
ExecReload=/usr/sbin/nft -f /etc/kvmlan.nft
ExecReload=$route up ${MULLVAD_VM_BRIDGES[*]}
ExecStop=-$route down
ExecStop=/usr/sbin/nft delete table inet kvmlan

[Install]
WantedBy=multi-user.target
EOF
)
  if [[ -f $unit ]] && [[ $(cat "$unit") == "$unit_text" ]]; then
    log "$unit up to date"
  else
    write_file "$unit" 0644 <<<"$unit_text"
    systemctl daemon-reload
  fi
  if [[ $(unit_state kvmlan.service) != enabled ]]; then
    if systemctl enable kvmlan.service >/dev/null 2>&1; then log "kvmlan.service enabled"; changed "enabled kvmlan.service"
    else warn "could not enable kvmlan.service"; fi
  fi
  if (( $(section_changes) == 0 )) && systemctl is-active -q kvmlan.service; then
    log "table inet kvmlan: no change (${MULLVAD_VM_BRIDGES[*]})"
  elif systemctl reload-or-restart kvmlan.service; then log "table inet kvmlan loaded: ${MULLVAD_VM_BRIDGES[*]}"
  else warn "kvmlan.service failed: journalctl -u kvmlan"; fi
  lan=$(mullvad lan get 2>/dev/null || true)
  case $lan in
    *block*) log "Mullvad Allow LAN: off (only the bridges are open)" ;;
    *allow*) warn "Mullvad Allow LAN is on: whole LAN open, this table is not needed (mullvad lan set block)" ;;
    *)       warn "could not read: mullvad lan get" ;;
  esac
  log "test: in the VM nmcli device status (connected), curl https://am.i.mullvad.net/connected"
  log "VM without a lease: in the VM sudo nmcli connection up <profile>"
}

# fw_policy <name> <ingress zone> <egress zone> <target>: permanent firewalld policy
fw_policy() {
  local name=$1 in=$2 out=$3 target=$4
  if [[ " $(firewall-cmd --permanent --get-policies) " != *" $name "* ]]; then
    firewall-cmd --permanent --new-policy="$name" >/dev/null ||
      { warn "could not create firewalld policy $name - skipped"; return 1; }
    log "firewalld policy $name created"; changed "firewalld policy $name"
  fi
  if ! firewall-cmd --permanent --policy="$name" --query-ingress-zone="$in" >/dev/null 2>&1; then
    if firewall-cmd --permanent --policy="$name" --add-ingress-zone="$in" >/dev/null; then
      changed "firewalld policy $name ingress $in"
    else warn "policy $name: ingress $in"; fi
  fi
  if ! firewall-cmd --permanent --policy="$name" --query-egress-zone="$out" >/dev/null 2>&1; then
    if firewall-cmd --permanent --policy="$name" --add-egress-zone="$out" >/dev/null; then
      changed "firewalld policy $name egress $out"
    else warn "policy $name: egress $out"; fi
  fi
  if [[ $(firewall-cmd --permanent --policy="$name" --get-target 2>/dev/null || true) != "$target" ]]; then
    if firewall-cmd --permanent --policy="$name" --set-target="$target" >/dev/null; then
      changed "firewalld policy $name target $target"
    else warn "policy $name: target $target"; fi
  fi
}

## Not CIS, NIST SP 800-53 SC-44 (detonation chamber) / SC-39 / CIS Controls v8.1 Control 9:
## random links in a throwaway VM (docs/browsevm.md). This section = its network only: libvirt
## NAT network "browse" on BROWSEVM_BRIDGE, firewalld zone "browsevm" + policies (DHCP + DNS
## to the host, nothing else), hostfw if_vm_iso (tunnel only, never a lab VM or the LAN), kvmlan
## marks (lease with Allow LAN off). Not autostarted: the VM unit starts it.
## DNS (2026-12-07): the VM's dnsmasq asks the VPN's resolver straight (vpn_dns4 of hostfw's
## local.conf), never the host's resolver: a page timing lookups learned what the host had
## looked up lately (shared cache). Answers with a private / loopback address are dropped
## (dnsmasq stop-dns-rebind: DNS rebinding, OWASP). Guests on the bridge cannot reach each
## other (libvirt <port isolated='yes'/>: each guest port talks to the host / NAT only, never to
## another guest port), so STP off: no loop possible, nothing for the host's bridge code to
## learn from a guest's BPDUs.
sec_browsevm() {
  local zone=browsevm net=browse xml=/etc/browsevm/network.xml want have rule dns cur
  if ! command -v virsh >/dev/null || ! command -v firewall-cmd >/dev/null; then
    warn "virsh or firewall-cmd missing - skipped"; return 0
  fi
  [[ $BROWSEVM_BRIDGE =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { warn "invalid BROWSEVM_BRIDGE - skipped"; return 0; }
  [[ $BROWSEVM_NET =~ ^(10|172\.(1[6-9]|2[0-9]|3[01])|192\.168)(\.[0-9]{1,3}){1,2}$ ]] &&
    [[ $(tr -cd . <<<"$BROWSEVM_NET") == .. ]] ||
    { warn "BROWSEVM_NET must be the first 3 bytes of a private /24 (e.g. 192.168.123) - skipped"; return 0; }
  # an address of that /24 on another interface (home LAN, another libvirt network) = clash
  have=$(ip -4 -o addr show to "$BROWSEVM_NET.0/24" 2>/dev/null | awk -v br="$BROWSEVM_BRIDGE" '$2 != br {print $2, $4}')
  if [[ -n $have ]]; then
    warn "$BROWSEVM_NET.0/24 already used: $have - pick another BROWSEVM_NET"; return 0
  fi

  # firewalld: zone + 2 policies, the same shape as libvirt's own (libvirt.zone,
  # libvirt-nat-out.policy, libvirt-to-host.policy) without ssh / tftp / IPv6:
  # to the host DHCP + DNS only, rest rejected; out = ACCEPT here, hostfw decides where.
  # DNS only to its own bridge address: a service in a policy is open on every host
  # address, so the lab network's dnsmasq (192.168.122.1:53, knows the lab VMs' names)
  # answered the browsing VM too (probe 2026-11-17). The VM's code counts as hostile.
  rule="rule family=\"ipv4\" destination address=\"$BROWSEVM_NET.1\" service name=\"dns\" accept"
  if [[ " $(firewall-cmd --permanent --get-zones) " == *" $zone "* ]]; then
    log "firewalld zone $zone exists"
  else
    firewall-cmd --permanent --new-zone="$zone" >/dev/null ||
      { warn "could not create firewalld zone $zone - skipped"; return 0; }
    log "firewalld zone $zone created"; changed "firewalld zone $zone"
  fi
  fw_policy "$zone-nat-out" "$zone" ANY ACCEPT || return 0
  fw_policy "$zone-to-host" "$zone" HOST REJECT || return 0
  if ! firewall-cmd --permanent --policy="$zone-to-host" --query-service=dhcp >/dev/null 2>&1; then
    if firewall-cmd --permanent --policy="$zone-to-host" --add-service=dhcp >/dev/null; then
      changed "firewalld policy $zone-to-host service dhcp"
    else warn "policy $zone-to-host: dhcp not added"; fi
  fi
  for have in $(firewall-cmd --permanent --policy="$zone-to-host" --list-services); do
    [[ $have == dhcp ]] || {
      firewall-cmd --permanent --policy="$zone-to-host" --remove-service="$have" >/dev/null || true
      log "policy $zone-to-host: service $have removed (dns: own bridge address only, below)"
      changed "firewalld policy $zone-to-host -service $have"; }
  done
  if ! firewall-cmd --permanent --policy="$zone-to-host" --query-rich-rule="$rule" >/dev/null 2>&1; then
    if firewall-cmd --permanent --policy="$zone-to-host" --add-rich-rule="$rule" >/dev/null; then
      changed "firewalld policy $zone-to-host DNS rule"
    else warn "policy $zone-to-host: DNS rule not added"; fi
  fi
  while IFS= read -r have; do
    # ours (also when firewalld writes it back in another spacing / order)
    [[ -z $have || ( $have == *"address=\"$BROWSEVM_NET.1\""* && $have == *"name=\"dns\""* ) ]] && continue
    firewall-cmd --permanent --policy="$zone-to-host" --remove-rich-rule="$have" >/dev/null || true
    log "policy $zone-to-host: rule removed: $have"; changed "firewalld policy $zone-to-host -rule"
  done < <(firewall-cmd --permanent --policy="$zone-to-host" --list-rich-rules)
  log "policy $zone-to-host: DHCP, DNS to $BROWSEVM_NET.1 only, the rest rejected"
  if (( $(section_changes) )); then
    if firewall-cmd --reload >/dev/null; then log "firewalld reloaded (own tables only: hostfw, Mullvad, kvmlan stay)"
    else warn "firewall-cmd --reload failed"; fi
  fi

  # the VPN's resolver inside the tunnel: the VM's only DNS upstream
  dns=$(awk '$1 == "vpn_dns4" { split($2, a, ","); print a[1]; exit }' "$HOSTFW_LOCAL" 2>/dev/null || true)
  if [[ ! $dns =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    warn "no vpn_dns4 in $HOSTFW_LOCAL (firewall/hostfw.local.example): network $net not written"; return 0
  fi

  # libvirt network: NAT, own bridge in that zone, no autostart, no IPv6
  write_file "$xml" 0644 <<EOF
<!-- harden-workstation.sh browsevm: network of the throwaway browsing VM -->
<network xmlns:dnsmasq='http://libvirt.org/schemas/network/dnsmasq/1.0'>
  <name>$net</name>
  <forward mode='nat'/>
  <bridge name='$BROWSEVM_BRIDGE' stp='off' delay='0' zone='$zone'/>
  <port isolated='yes'/>
  <dns>
    <forwarder addr='$dns'/>
  </dns>
  <ip address='$BROWSEVM_NET.1' prefix='24'>
    <dhcp>
      <range start='$BROWSEVM_NET.10' end='$BROWSEVM_NET.20'/>
    </dhcp>
  </ip>
  <dnsmasq:options>
    <dnsmasq:option value='stop-dns-rebind'/>
  </dnsmasq:options>
</network>
EOF
  if virsh -q -c qemu:///system net-info "$net" >/dev/null 2>&1; then
    have=$(virsh -q -c qemu:///system net-info "$net" | sed -n 's/^Bridge: *//p')
    if [[ $have != "$BROWSEVM_BRIDGE" ]]; then
      warn "network $net exists with bridge '$have', not $BROWSEVM_BRIDGE - not touched"; return 0
    fi
    cur=$(virsh -q -c qemu:///system net-dumpxml --inactive "$net" 2>/dev/null || true)
    if [[ $cur == *"<forwarder addr='$dns'/>"* && $cur == *"stp='off'"* && $cur == *"value='stop-dns-rebind'"* &&
          $cur == *"<port isolated='yes'/>"* ]]; then
      log "libvirt network $net up to date (bridge $have, DNS via $dns only, rebind answers dropped, guests isolated, STP off)"
    elif virsh -q -c qemu:///system net-info "$net" | grep -E '^Active: *yes' >/dev/null; then
      warn "network $net is in use (the VM or a build): DNS / isolation / STP change not made, run this section again with the VM off"
    elif ! virsh -q -c qemu:///system net-undefine "$net" >/dev/null; then
      warn "network $net: virsh net-undefine failed, not changed"; return 0
    elif virsh -q -c qemu:///system net-define --validate "$xml" >/dev/null; then
      log "libvirt network $net defined again: DNS via $dns only, rebind answers dropped, guests isolated, STP off"
      changed "libvirt network $net (DNS upstream, rebind, guest isolation, STP)"
    else
      # the network as it was, so the VM still starts
      printf '%s\n' "$cur" > "$xml.old"
      if virsh -q -c qemu:///system net-define "$xml.old" >/dev/null; then
        warn "network $net: the new definition was refused, the old one is back ($xml.old)"
      else
        warn "network $net: neither the new nor the old definition was taken: sudo virsh net-define $xml"
      fi
      return 0
    fi
  else
    virsh -q -c qemu:///system net-define "$xml" >/dev/null ||
      { warn "virsh net-define $xml failed"; return 0; }
    log "libvirt network $net defined"; changed "libvirt network $net"
  fi
  if virsh -q -c qemu:///system net-info "$net" 2>/dev/null | grep -E '^Autostart: *yes' >/dev/null; then
    virsh -q -c qemu:///system net-autostart --disable "$net" >/dev/null 2>&1 || true
    changed "libvirt network $net autostart off"
  fi

  # the other two places that must know the bridge
  if [[ " ${MULLVAD_VM_BRIDGES[*]} " != *" $BROWSEVM_BRIDGE "* ]]; then
    warn "$BROWSEVM_BRIDGE not in MULLVAD_VM_BRIDGES: no lease with Allow LAN off (run kvmlan after fixing)"
  fi
  if nft list set inet hostfw if_vm_iso 2>/dev/null | grep -F "\"$BROWSEVM_BRIDGE\"" >/dev/null; then
    log "hostfw: $BROWSEVM_BRIDGE in if_vm_iso (tunnel only)"
  else
    warn "hostfw live table has no $BROWSEVM_BRIDGE in if_vm_iso: install the new hostfw first"
  fi
  log "start for a test: sudo virsh net-start $net (stop: sudo virsh net-destroy $net)"
}

## Not CIS. sVirt = what the QEMU process of a VM may touch on the host (docs/browsevm.md,
## "SELinux (host)"; NIST SP 800-53 AC-6, SC-39). SELinux booleans that widen it are turned
## off (SVIRT_OFF_BOOLEANS: host USB devices, files on NFS; no VM here uses either), and
## libvirt refuses a domain that asks to run without sVirt (qemu.conf
## security_require_confined = 1; libvirt's default is 0 = <seclabel type='none'/> works).
# qemu-bridge-helper is setuid root and lets any user put a tap on a bridge its ACL allows
# (Fedora: "allow virbr0" = the lab bridge, past its firewall policy). No allow line =
# every bridge refused (qemu-bridge-helper.c: default deny, deny wins). libvirt system VMs
# do not use the helper. Mode and owner of the file stay as the package made them
bridge_acl() {
  local f=/etc/qemu/bridge.conf tmp
  [[ -f $f ]] || { log "$f missing (no qemu bridge helper) - nothing to do"; return 0; }
  tmp=$(mktemp)
  printf '%s\n' '# qemu-bridge-helper: no bridge for anyone (svirt section). System VMs do not' \
    '# use the helper. An allow line here lets every user attach a tap to that bridge.' \
    'deny all' > "$tmp"
  commit_file "$f" "$tmp"
  log "$f: deny all (no user may attach a tap to a bridge)"
}

sec_svirt() {
  local conf=/etc/libvirt/qemu.conf b u on=()
  bridge_acl            # not an SELinux setting: also without SELinux
  if ! command -v getsebool >/dev/null || ! command -v selinuxenabled >/dev/null || ! selinuxenabled; then
    warn "SELinux off or its tools missing - skipped"; return 0
  fi
  for b in "${SVIRT_OFF_BOOLEANS[@]}"; do
    [[ $b =~ ^virt_[a-z_]+$ ]] || { warn "SVIRT_OFF_BOOLEANS: '$b' is not a virt_ boolean - left"; continue; }
    case $(getsebool "$b" 2>/dev/null) in
      *"--> on")  on+=("$b=off") ;;
      *"--> off") log "boolean $b is off" ;;
      *)          warn "boolean $b not known to this policy - left" ;;
    esac
  done
  if (( ${#on[@]} )); then
    # one policy rebuild for all of them (-P: kept over reboots)
    if setsebool -P "${on[@]}"; then log "booleans set (persistent): ${on[*]}"; changed "booleans ${on[*]}"
    else warn "setsebool -P ${on[*]} failed"; fi
  fi

  [[ -f $conf ]] || { warn "$conf missing (libvirt QEMU driver not installed?) - skipped"; return 0; }
  if grep -Eq '^[[:space:]]*security_require_confined[[:space:]]*=[[:space:]]*1[[:space:]]*$' "$conf"; then
    log "$conf: security_require_confined = 1"
  else
    set_kv "$conf" security_require_confined 1
    log "$conf: security_require_confined = 1 (a domain without sVirt is refused)"
    # the daemon reads qemu.conf at start; running VMs survive its restart
    for u in virtqemud.service libvirtd.service; do
      if systemctl is-active --quiet "$u"; then
        if systemctl try-restart "$u"; then log "$u restarted"; else warn "$u restart failed"; fi
      fi
    done
  fi
}

## Not CIS. USBGuard: only devices in rules.conf work, locked or not, before login too.
## A flash drive: sudo usb-allow-storage (installed here) allows ONE blocked device whose
## every interface is mass storage, until it is unplugged. GNOME usb-protection off (it
## allows every new device while unlocked); usbguard-dbus not needed (masked).
## Package layered by hand first (rpm-ostree install usbguard, reboot).
## Run 1 starts the daemon, NOT enabled (a reboot turns it off again): test, then run 2
## enables it. The internal keyboard of many laptops is a USB device.
sec_usbguard() {
  local rules=/etc/usbguard/rules.conf conf=/etc/usbguard/usbguard-daemon.conf
  local pk=/etc/polkit-1/rules.d/70-usbguard-gnome.rules tool=/usr/local/sbin/usb-allow-storage
  local src gen cfg_changed=0 c0
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/usbguard/usb-allow-storage.sh"
  if ! rpm -q usbguard >/dev/null 2>&1; then
    warn "usbguard not installed: rpm-ostree install usbguard, reboot, run again"
    return 0
  fi
  [[ -f $src ]] || { warn "$src missing: run the script from the repo"; return 0; }

  # rules: from the devices present now, only while the file has no rule (mine stays mine)
  if grep -Eq '^[[:space:]]*(allow|block|reject)[[:space:]]' "$rules" 2>/dev/null; then
    log "$rules has rules: kept"
  else
    gen="$(usbguard generate-policy)" || { warn "usbguard generate-policy failed"; return 0; }
    if [[ $USBGUARD_BLOCK_BLUETOOTH == yes ]]; then
      # only devices whose every interface is Bluetooth (e0:01:01)
      gen="$(sed -E '/ with-interface (e0:01:01|\{ (e0:01:01 )+\}) /s/^allow /block /' <<<"$gen")"
    fi
    grep -q ' 03:01:01' <<<"$gen" || warn "no USB keyboard in the rules (fine if the keyboard is not USB)"
    write_file "$rules" 0600 <<<"$gen"
    log "$(grep -c '^allow ' "$rules") allow / $(grep -c '^block ' "$rules") block rules from the devices present now"
    cfg_changed=1
  fi

  # IPC (usbguard CLI) for root only; Fedora default also lets wheel change rules without
  # a password
  if grep -qx 'IPCAllowedGroups=' "$conf"; then
    log "usbguard IPC: root only"
  else
    backup "$conf"
    sed -i -E 's/^IPCAllowedGroups=.*/IPCAllowedGroups=/' "$conf"
    grep -qx 'IPCAllowedGroups=' "$conf" || printf 'IPCAllowedGroups=\n' >> "$conf"
    restorecon -F "$conf" 2>/dev/null || true
    log "usbguard IPC: root only (usbguard CLI needs sudo)"
    cfg_changed=1; changed "$conf IPCAllowedGroups="
  fi

  # flash drives: a root owned copy, a root tool never runs from my home
  if cmp -s "$src" "$tool"; then
    log "$tool up to date"
  else
    backup "$tool"
    install -o root -g root -m 0755 "$src" "$tool"
    restorecon -F "$tool" 2>/dev/null || true
    log "installed $tool (flash drive: sudo usb-allow-storage)"; changed "$tool"
  fi

  # GNOME usb-protection off + locked (GNOME default is on)
  if [[ -e $pk ]]; then
    backup "$pk"
    rm -f "$pk"
    log "removed $pk"; changed "removed $pk"
  fi
  grep -qs 'system-db:local' /etc/dconf/profile/user || warn "no system-db:local in /etc/dconf/profile/user: run the gnome section first"
  c0=$(section_changes)
  write_file /etc/dconf/db/local.d/90-usbguard 0644 <<'EOF'
[org/gnome/desktop/privacy]
usb-protection=false
EOF
  write_file /etc/dconf/db/local.d/locks/90-usbguard 0644 <<'EOF'
/org/gnome/desktop/privacy/usb-protection
EOF
  if (( $(section_changes) != c0 )); then
    if dconf update; then log "dconf updated"; else warn "dconf update failed - run: sudo dconf update"; fi
  fi
  if rpm -q usbguard-dbus >/dev/null 2>&1 && [[ $(unit_state usbguard-dbus.service) != masked* ]]; then
    systemctl disable --now usbguard-dbus.service >/dev/null 2>&1 || true
    if systemctl mask usbguard-dbus.service >/dev/null 2>&1; then log "usbguard-dbus masked"; changed "masked usbguard-dbus.service"
    else warn "could not mask usbguard-dbus.service"; fi
  fi
  if rpm -q usbguard-dbus >/dev/null 2>&1; then
    warn "usbguard-dbus not needed: rpm-ostree uninstall usbguard-dbus, reboot"
  fi

  if systemctl is-enabled -q usbguard.service; then
    if (( cfg_changed )); then
      if systemctl restart usbguard.service; then log "usbguard restarted"; else warn "usbguard restart failed"; fi
    fi
    log "usbguard enabled"
  elif systemctl is-active -q usbguard.service; then
    if (( cfg_changed )); then
      systemctl restart usbguard.service
      warn "config changed: usbguard restarted, still NOT enabled - test again, then run again"
      return 0
    fi
    systemctl enable usbguard.service
    log "usbguard enabled (from the next boot too)"; changed "enabled usbguard.service"
  else
    systemctl start usbguard.service
    log "usbguard started, NOT enabled (a reboot turns it off again)"; changed "started usbguard.service"
    log "test: keyboard + touchpad, a new device stays blocked, sudo usb-allow-storage; then run this section again"
  fi
}

sec_appunit() {
  local tool=/usr/local/bin/app-unit dir=/usr/local/share/applications
  local src id from to home
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/appunit/app-unit.sh"
  [[ -f $src ]] || { warn "$src missing: run the script from the repo"; return 0; }
  if cmp -s "$src" "$tool"; then
    log "$tool up to date"
  else
    backup "$tool"
    install -o root -g root -m 0755 "$src" "$tool"
    restorecon -F "$tool" 2>/dev/null || true
    log "installed $tool"; changed "$tool"
  fi
  home=""
  [[ -n $TARGET_USER ]] && home=$(user_home "$TARGET_USER")
  for id in "${APP_UNITS[@]}"; do
    from=/usr/share/applications/$id.desktop
    to=$dir/$id.desktop
    if [[ ! -f $from ]]; then warn "$from missing: $id not installed, skipped"; continue; fi
    if grep -q '^DBusActivatable=true' "$from"; then
      warn "$id is D-Bus activated (Exec not used): skipped"; continue
    fi
    # same desktop id, earlier in XDG_DATA_DIRS: GNOME, default browser, MIME use this one
    { printf '# Generated by harden-workstation.sh (appunit) from %s.
' "$from"
      printf '# Run the section again after an update of %s.
' "$id"
      sed -E "s#^Exec=#Exec=$tool $id #" "$from"
    } | write_file "$to" 0644
    if [[ -n $home && -e $home/.local/share/applications/$id.desktop ]]; then
      warn "$home/.local/share/applications/$id.desktop wins over $to: remove it"
    fi
  done
  log "close the apps, then log out and in once: started from the menu they run in app-<id>@<pid>.service"
}

## CIS Controls v8.1 7.3, 7.4 (automated OS and application patch
## management): rpm-ostree's own automatic updates (rpm-ostreed.conf AutomaticUpdatePolicy,
## rpm-ostreed-automatic.timer: an hour after boot, then daily). "stage" downloads the new
## deployment with its layered packages (Mullvad VPN, Brave, ...) and leaves it for the next
## boot (ostree-finalize-staged): nothing changes under a running session, the previous
## deployment stays in GRUB (rpm-ostree rollback). Flatpaks: a system unit for system-wide
## installs, a global user unit for each user's own. Both daily, Persistent.
# fwupd: no report to LVFS from any remote (no ReportURI = nothing to send to, even after
# a "yes" by mistake; Automatic*Reports=false). Same edit as admin script 27 (2026-11-16).
fwupd_reports_off() {
  local f new cfg_changed=0
  for f in /etc/fwupd/remotes.d/*.conf; do
    [[ -f $f ]] || continue
    grep -qE '^#?[[:space:]]*(Security)?ReportURI[[:space:]]*=' "$f" || continue
    new=$(sed -E -e 's/^((Security)?ReportURI[[:space:]]*=.*)$/#\1/' \
                 -e 's/^(AutomaticReports|AutomaticSecurityReports)[[:space:]]*=.*$/\1=false/' "$f")
    grep -qE '^AutomaticReports=' <<<"$new" || new+=$'\nAutomaticReports=false'
    grep -qE '^AutomaticSecurityReports=' <<<"$new" || new+=$'\nAutomaticSecurityReports=false'
    if [[ $new == "$(cat "$f")" ]]; then
      log "$f: firmware reports already off"
      continue
    fi
    backup "$f"
    printf '%s\n' "$new" > "$f"
    restorecon -F "$f" 2>/dev/null || true
    log "$f: firmware reports off (no report address, nothing automatic)"
    cfg_changed=1; changed "$f reports off"
  done
  if (( cfg_changed )); then
    systemctl try-restart fwupd.service >/dev/null 2>&1 || true
  fi
}

sec_autoupdate() {
  local conf=/etc/rpm-ostreed.conf
  case $AUTO_UPDATE_POLICY in
    none|check|stage) ;;
    *) warn "AUTO_UPDATE_POLICY '$AUTO_UPDATE_POLICY': none, check or stage (apply reboots by itself: not here) - skipped"; return 0 ;;
  esac
  if command -v rpm-ostree >/dev/null && [[ -f $conf ]]; then
    if grep -Eq "^AutomaticUpdatePolicy=$AUTO_UPDATE_POLICY\$" "$conf"; then
      log "$conf: AutomaticUpdatePolicy=$AUTO_UPDATE_POLICY"
    else
      backup "$conf"
      if grep -Eq '^[#[:space:]]*AutomaticUpdatePolicy[[:space:]]*=' "$conf"; then
        sed -i -E "s|^[#[:space:]]*AutomaticUpdatePolicy[[:space:]]*=.*|AutomaticUpdatePolicy=$AUTO_UPDATE_POLICY|" "$conf"
      elif grep -q '^\[Daemon\]' "$conf"; then
        sed -i "/^\[Daemon\]/a AutomaticUpdatePolicy=$AUTO_UPDATE_POLICY" "$conf"
      else
        printf '[Daemon]\nAutomaticUpdatePolicy=%s\n' "$AUTO_UPDATE_POLICY" >> "$conf"
      fi
      restorecon -F "$conf" 2>/dev/null || true
      log "$conf: AutomaticUpdatePolicy=$AUTO_UPDATE_POLICY"; changed "$conf AutomaticUpdatePolicy=$AUTO_UPDATE_POLICY"
      rpm-ostree reload || warn "rpm-ostree reload failed"
    fi
    if [[ $AUTO_UPDATE_POLICY == none ]]; then
      if [[ $(unit_state rpm-ostreed-automatic.timer) == enabled ]] || systemctl is-active -q rpm-ostreed-automatic.timer; then
        if systemctl disable --now rpm-ostreed-automatic.timer >/dev/null 2>&1; then
          log "rpm-ostreed-automatic.timer off"; changed "disabled rpm-ostreed-automatic.timer"
        else warn "could not disable rpm-ostreed-automatic.timer"; fi
      fi
    elif enable_unit rpm-ostreed-automatic.timer now; then
      log "rpm-ostreed-automatic.timer on (an hour after boot, then daily)"
    else
      warn "could not enable rpm-ostreed-automatic.timer"
    fi
    rpm-ostree status 2>/dev/null | grep -E 'AutomaticUpdates' || true
  else
    warn "no rpm-ostree / $conf: OS updates left as they are"
  fi

  # Firmware: metadata only. Installing (UEFI dbx, device firmware) stays a reviewed
  # admin step (docs/secure-boot.md, Revocation list): fwupd never installs by itself.
  # Reports first: with AutomaticReports=true a plain `fwupdmgr refresh` uploads any
  # unreported update (lessons-learned.md, fwupd).
  if [[ $FIRMWARE_REPORTS == no ]]; then
    fwupd_reports_off
  fi
  if [[ $FIRMWARE_METADATA_REFRESH == yes ]]; then
    if ! unit_exists fwupd-refresh.timer; then
      warn "no fwupd-refresh.timer: firmware metadata left as it is"
    elif ! systemd-analyze calendar "$FIRMWARE_METADATA_CALENDAR" >/dev/null 2>&1; then
      warn "FIRMWARE_METADATA_CALENDAR '$FIRMWARE_METADATA_CALENDAR': not a systemd calendar - timer left as it is"
    else
      local dropin=/etc/systemd/system/fwupd-refresh.timer.d
      local c0
      c0=$(section_changes)
      if [[ -f $dropin/50-once-a-day.conf ]]; then         # name until 2026-11-16
        backup "$dropin/50-once-a-day.conf"
        rm -f "$dropin/50-once-a-day.conf"; changed "removed $dropin/50-once-a-day.conf"
      fi
      write_file "$dropin/50-schedule.conf" 0644 <<EOF
# silverblue-privacy-hardening: firmware metadata on a calendar (Fedora's timer: every hour)
[Timer]
OnCalendar=
OnCalendar=$FIRMWARE_METADATA_CALENDAR
EOF
      if (( $(section_changes) != c0 )); then
        systemctl daemon-reload
        systemctl try-restart fwupd-refresh.timer >/dev/null 2>&1 || true
      fi
      if enable_unit fwupd-refresh.timer now; then
        log "fwupd-refresh.timer on ($FIRMWARE_METADATA_CALENDAR, firmware metadata only, nothing installed)"
      else
        warn "could not enable fwupd-refresh.timer"
      fi
    fi
  fi

  if [[ $FLATPAK_AUTO_UPDATE != yes ]]; then
    log "FLATPAK_AUTO_UPDATE=$FLATPAK_AUTO_UPDATE: Flatpak updates left as they are"; return 0
  fi
  command -v flatpak >/dev/null || { warn "no flatpak: skipped"; return 0; }
  write_file /etc/systemd/system/flatpak-update-system.service 0644 <<'EOF'
# harden-workstation.sh autoupdate: system-wide Flatpaks
[Unit]
Description=Update system Flatpaks
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/flatpak update --system --noninteractive --assumeyes
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=1h
EOF
  write_file /etc/systemd/system/flatpak-update-system.timer 0644 <<'EOF'
# harden-workstation.sh autoupdate
[Unit]
Description=Daily update of system Flatpaks

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
OnBootSec=20min

[Install]
WantedBy=timers.target
EOF
  write_file /etc/systemd/user/flatpak-update-user.service 0644 <<'EOF'
# harden-workstation.sh autoupdate: this user's own Flatpaks (--user installs)
[Unit]
Description=Update my Flatpaks

[Service]
Type=oneshot
ExecStart=/usr/bin/flatpak update --user --noninteractive --assumeyes
Nice=10
EOF
  write_file /etc/systemd/user/flatpak-update-user.timer 0644 <<'EOF'
# harden-workstation.sh autoupdate
[Unit]
Description=Daily update of my Flatpaks

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
OnBootSec=20min

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  if enable_unit flatpak-update-system.timer now; then
    log "flatpak-update-system.timer on (daily)"
  else
    warn "could not enable flatpak-update-system.timer"
  fi
  if [[ $(systemctl --global is-enabled flatpak-update-user.timer 2>/dev/null || true) == enabled ]]; then
    log "flatpak-update-user.timer on for every user"
  elif systemctl --global enable flatpak-update-user.timer >/dev/null 2>&1; then
    log "flatpak-update-user.timer on for every user (from their next login)"; changed "enabled flatpak-update-user.timer (global)"
  else
    warn "could not enable flatpak-update-user.timer globally"
  fi
}

# CIS: chrony with configured servers. Beyond CIS: authenticated time only (NTS, RFC 8915).
# Plain NTP can be changed on the way (certificates, log times); a pool or DHCP servers let
# the network pick my clock. Two national time labs, both NTS, free, no sign-up:
#   Netnod (SE) https://www.netnod.se/netnod-time/how-to-use-nts
#   PTB (DE)    https://www.ptb.de -> Time synchronization ... NTP (ptbtime4: other site)
# NTS-KE tcp 4460, then NTP (Netnod: udp 4123): both via the tunnel (hostfw out_new).
# DNS only via the tunnel (netprivacy): no time sync without Mullvad, the RTC keeps time.
sec_time() {
  write_file /etc/chrony.conf 0644 <<'EOF'
# harden-workstation.sh time: NTS only, no pool, no servers from DHCP
server sth1.nts.netnod.se iburst nts
server sth2.nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
server ptbtime2.ptb.de iburst nts
server ptbtime4.ptb.de iburst nts

# only authenticated sources; at least 2 must agree before the clock is set
authselectmode require
minsources 2

driftfile /var/lib/chrony/drift
makestep 1.0 3
rtcsync
ntsdumpdir /var/lib/chrony
leapseclist /usr/share/zoneinfo/leap-seconds.list
logdir /var/log/chrony
EOF
  if (( $(section_changes) == 0 )); then return 0; fi
  if systemctl restart chronyd; then log "chronyd restarted"; else warn "restart chronyd failed: journalctl -u chronyd"; fi
  log "check in a minute: chronyc -N authdata (Mode NTS, KE > 0), chronyc -n sources"

}

# Not CIS: kernel args (KERNEL_ARGS). Used from the next boot; the deployment before it
# stays in GRUB (rollback: pick it there, then sudo rpm-ostree rollback).
#   initcall_blacklist=af_alg_init: AF_ALG (kernel crypto API from user space) never
#   starts. Upstream deprecated it (attack surface); CVE-2026-31431 (Copy Fail) was in
#   algif_aead, part of it. The usual mitigation blocks algif_aead_init only;
#   af_alg_init blocks the whole family. Before: 2 days of audit (key af-alg), no
#   program used it; LUKS2 aes-xts-plain64 + argon2id unlocks without it (cryptsetup
#   >= 2.8.7 falls back to a userspace library). Test 2026-11-01: boot + unlock OK,
#   socket(AF_ALG) -> errno 97. Not for: Adiantum / Serpent / Twofish LUKS volumes,
#   BlueZ mesh, iwd.
#   page_alloc.shuffle=1: page allocator free lists in random order (built in with
#   CONFIG_SHUFFLE_PAGE_ALLOCATOR, off by default): harder to predict where an object
#   lands in memory. Check: /sys/module/page_alloc/parameters/shuffle = Y.
#   rd.shell=0 rd.emergency=halt: a failure in the initramfs halts the machine instead of
#   a root shell (dracut.cmdline(7); rd.emergency needs rd.shell=0). That shell may run
#   after the LUKS unlock. Only worth it with a GRUB password (grub2-setpassword, by
#   hand): without one anyone at the menu removes these args. Rollback still works:
#   boot entries stay unrestricted, only edit / command line / firmware entry ask.
#   init_on_free=1: freed memory is zeroed at once (a use-after-free or an uninitialized
#   read finds zeros, not old data). Fedora sets init_on_alloc only.
#   iommu.strict=1: a device loses DMA access to a buffer as soon as the driver unmaps
#   it (the default lazy mode batches the IOTLB flush: a short window).
#   Both after a 4-day trial (2026-11-03 to 2026-11-07, tools/kargs-bench.sh): no felt
#   slowdown (desktop, Steam), podman start +0.08 s, IOMMU faults 0.
#   Idea source: secureblue default kargs, minus what the Fedora kernel config already
#   does (init_on_alloc, slab_nomerge, randomize_kstack_offset).
#   IOMMU (KSPP, 2026-11-24): the arg of this CPU's vendor, iommu.passthrough=0 (no
#   device gets the identity map, also if a kernel build changes the default) and
#   efi=disable_early_pci_dma (the EFI stub clears bus mastering on PCI bridges: no DMA
#   from a device before the kernel's IOMMU is up). Check after boot: kernel log
#   "DMAR: IOMMU enabled" / "AMD-Vi: ... Interrupt remapping enabled", "IRQ remapping",
#   every /sys/kernel/iommu_groups/*/type = DMA (docs/verification.md).
#   ia32_emulation=off (2026-12-11, Linux 6.7+ boot parameter, kernel-parameters.txt): no
#   32-bit programs and no 32-bit system call entry (int 0x80, sysenter) for any process:
#   the compat code an exploit could reach is gone (a sandboxed browser too). Only Steam
#   needs 32-bit here: tools/ia32.sh on / off (a reboot each). Check: a 32-bit program
#   gets "Exec format error" (tools/ia32.sh status runs a 96-byte one).
CPUINFO=/proc/cpuinfo
EFI_DIR=/sys/firmware/efi

# cpu_vendor: vendor_id of the first CPU (GenuineIntel, AuthenticAMD, ...) or empty
cpu_vendor() {
  local line
  while IFS= read -r line; do
    if [[ $line =~ ^vendor_id[[:space:]]*:[[:space:]]*([A-Za-z]+) ]]; then
      echo "${BASH_REMATCH[1]}"; return 0
    fi
  done < "$CPUINFO"
  return 0
}

sec_kargs() {
  local vendor
  local -a karg_list=("${KERNEL_ARGS[@]}")
  case $IOMMU in
    vendor)
      vendor=$(cpu_vendor)
      case $vendor in
        GenuineIntel) karg_list+=(intel_iommu=on) ;;
        AuthenticAMD) karg_list+=(amd_iommu=force_isolation) ;;
        *) warn "CPU vendor '${vendor:-unknown}': no IOMMU arg for it (add one by hand)" ;;
      esac
      karg_list+=(iommu.passthrough=0) ;;
    no) ;;
    *) die "IOMMU must be vendor or no" ;;
  esac
  case $EARLY_PCI_DMA_OFF in
    yes) if [[ -d $EFI_DIR ]]; then karg_list+=(efi=disable_early_pci_dma)
         else log "not an EFI boot: efi=disable_early_pci_dma not added"; fi ;;
    no) ;;
    *) die "EARLY_PCI_DMA_OFF must be yes or no" ;;
  esac
  case $IA32_EMULATION in
    off) karg_list+=(ia32_emulation=off) ;;
    on) ;;
    *) die "IA32_EMULATION must be off or on" ;;
  esac
  if (( ${#karg_list[@]} == 0 )); then log "no kernel args wanted: nothing to add"; return; fi
  add_karg "${karg_list[@]}"
  log "new args work from the next boot; boot or unlock fails: previous entry in GRUB (Esc / Shift)"
}

## Not CIS (2026-11-23, asked by me; MITRE ATT&CK T1547.013 XDG autostart,
## T1543.002 systemd service, T1546.004 shell config): the daily user's start places, the
## places in a home a program can set itself to run again from.
## - Unused ones (HOME_LOCK_*): made (empty folder, empty file, .inputrc that includes
##   /etc/inputrc) and immutable, the shell start files as they are: nothing new can be put
##   there, not by a program in my session, not by me (sudo chattr -i to change: rollback.md)
## - In use (HOME_WATCH_DIRS: ~/.local/bin, desktop files, ~/.ssh, git, podman): writable
## - Read access for sectop's home watch (sectop-home@<daily>): ACL entries set as the
##   daily user (x on the way, r-x on the folders, nothing on files: names + metadata only).
##   The home shows 710 then (ACL mask), group still nothing. Root never reads a file here
## - Not covered: renaming a whole parent (~/.config) and making a new one (the watch shows
##   it: new inode / ctime); a program started from elsewhere (exec allowlist: later, VM test)
HOME_LOCK_DIRS=(.config/autostart .config/systemd/user .config/systemd/user.control
                .config/systemd/user.conf.d .config/environment.d .config/user-tmpfiles.d
                .config/containers/systemd .config/fish .bashrc.d bin
                .local/share/systemd/user .local/share/dbus-1/services
                .local/share/gnome-shell/extensions .local/share/nautilus/scripts
                .local/share/bash-completion .local/share/flatpak/exports)
HOME_LOCK_FILES=(.bashrc .bash_profile .bash_logout .bash_login .profile .inputrc
                 .bash_completion .pam_environment .zshrc .zshenv .zprofile .zlogin
                 .xprofile .xsessionrc .xinitrc .config/bash_completion .config/systemd/user.conf)
# folder:depth read by the watch (sectop core/homed.py SPOTS), kept writable
HOME_WATCH_DIRS=(.local/bin:3 .local/share/applications:3 .local/share/mime:1
                 .local/share/flatpak/overrides:3 .config/git:3 .config/containers:3 .ssh:2
                 .local/lib:2)
HOME_WATCHER=sectop-home

# home_chain <home> <rel> <user>: every part of rel that exists is no link and owned by
# user (a link swapped in would make root lock / change something else)
home_chain() {
  local p=$1 part
  local -a parts
  IFS=/ read -ra parts <<< "$2"
  for part in "${parts[@]}"; do
    p=$p/$part
    [[ -e $p || -L $p ]] || return 0
    [[ ! -L $p ]] || return 1
    [[ $(stat -c %U -- "$p") == "$3" ]] || return 1
  done
}

# acl_has <user> <path> <perm>: path's ACL has user:HOME_WATCHER with perm (x / r-x)
acl_has() {
  local e
  e=$(runuser -u "$1" -- getfacl -cp -- "$2" 2>/dev/null | awk -F: -v w="$HOME_WATCHER" \
      '$1 == "user" && $2 == w { print $3 }')
  case $3 in
    x)   [[ $e == *x ]] ;;
    r-x) [[ $e == r?x ]] ;;
  esac
}

# home_flag <get|set|clear> <user> <rel>: the immutable flag of $HOME_HL/<rel> (rel "" =
# the home). The user can swap any part for a link at any time, and root acting by path
# would lock / unlock what the link points to (audit 2026-12-05: check, then act). So:
# one fd per part, from the home down, each opened without following a link
# (O_PATH | O_NOFOLLOW) and checked (the user's folder on the way; at the end the user's
# file or folder, no link); the flag through that fd (ioctl FS_IOC_GETFLAGS / SETFLAGS on
# /proc/self/fd/N, the same inode whatever the path says by then). get prints i or -,
# set / clear print changed or same. Exit 1 = refused (said why), 2 = flag not read / set.
home_flag() {
  python3 -I - "$1" "$(id -u -- "$2")" "$HOME_HL" "$3" <<'PY'
import array, fcntl, os, stat, sys
op, uid, home, rel = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
GETFLAGS, SETFLAGS, IMMUTABLE = 0x80086601, 0x40086602, 0x10    # linux/fs.h, 64-bit
where = os.path.join(home, rel) if rel else home


def refuse(why, code=1):
    print(f"home_flag: {where}: {why}", file=sys.stderr)
    sys.exit(code)


if op not in ("get", "set", "clear"):
    refuse(f"unknown op {op}", 2)
try:
    fd = os.open(home, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
    for part in rel.split("/") if rel else []:
        st = os.fstat(fd)
        if part in ("", ".", ".."):
            refuse("empty, '.' or '..' part")
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
            refuse("a part on the way is not the user's folder")
        fd = os.open(part, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    st = os.fstat(fd)
except OSError as e:
    refuse(e.strerror)
if stat.S_ISLNK(st.st_mode):
    refuse("a link")
if st.st_uid != uid:
    refuse(f"owner uid {st.st_uid}, not the user's")
if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
    refuse("not a file or folder")
try:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
    if stat.S_ISDIR(st.st_mode):
        flags |= os.O_DIRECTORY
    rfd = os.open(f"/proc/self/fd/{fd}", flags)
    buf = array.array("i", [0])
    fcntl.ioctl(rfd, GETFLAGS, buf, True)
    if op == "get":
        print("i" if buf[0] & IMMUTABLE else "-")
        sys.exit(0)
    new = buf[0] | IMMUTABLE if op == "set" else buf[0] & ~IMMUTABLE
    if new == buf[0]:
        print("same")
        sys.exit(0)
    buf[0] = new
    fcntl.ioctl(rfd, SETFLAGS, buf)
    print("changed")
except OSError as e:
    refuse(f"flag: {e.strerror}", 2)
PY
}

# hl_locked <user> <rel>: immutable (home_flag get)
hl_locked() { [[ $(home_flag get "$1" "$2" 2>/dev/null) == i ]]; }

# hl_lock <user> <rel>: immutable unless it is (home_flag set; refused: said, left)
hl_lock() {
  local out
  if ! out=$(home_flag set "$1" "$2"); then warn "${2:-home}: not locked (above)"; return 0; fi
  if [[ $out == changed ]]; then changed "chattr +i $2"; fi
  return 0
}

# acl_give <user> <rel> <perm>: as the user; an immutable one is unlocked for it and
# locked again through home_flag (the lock step after it counts its own change)
acl_give() {
  local u=$1 rel=$2 perm=$3 f=$HOME_HL${2:+/$2} relock=0
  acl_has "$u" "$f" "$perm" && return 0
  if hl_locked "$u" "$rel"; then
    if ! home_flag clear "$u" "$rel" >/dev/null; then warn "$f: not unlocked (above): no ACL"; return 0; fi
    relock=1
  fi
  runuser -u "$u" -- setfacl -m "u:$HOME_WATCHER:${perm//-/}" -- "$f" ||
    warn "setfacl $f failed"
  if (( relock )) && ! home_flag set "$u" "$rel" >/dev/null; then warn "$f: not locked again (above)"; fi
  if [[ -z $rel ]]; then changed "acl $HOME_WATCHER $perm (home)"
  else changed "acl $HOME_WATCHER $perm $rel"; fi
}

sec_homelock() {
  local u=$TARGET_USER grp e rel depth f p d acl=1 n_l=0 n_w=0
  local -A ways=()
  if [[ -z $u ]] || ! id "$u" >/dev/null 2>&1; then warn "no daily user: homelock skipped"; return 0; fi
  if [[ -n $ADMIN_USER && $u == "$ADMIN_USER" ]]; then
    log "daily user = admin: its home has the accounts section's lock"; return 0
  fi
  HOME_HL=$(user_home "$u")
  grp=$(id -gn "$u")
  [[ $HOME_HL == /?* && -d $HOME_HL && ! -L $HOME_HL ]] || { warn "home '$HOME_HL' not found: skipped"; return 0; }
  command -v chattr >/dev/null && command -v lsattr >/dev/null || { warn "no chattr / lsattr: skipped"; return 0; }
  command -v runuser >/dev/null || { warn "no runuser: skipped"; return 0; }
  if ! command -v setfacl >/dev/null || ! command -v getfacl >/dev/null; then
    warn "no setfacl / getfacl (package acl): no read access for sectop's home watch"; acl=0
  elif ! id "$HOME_WATCHER" >/dev/null 2>&1; then
    warn "no user $HOME_WATCHER (sectop install.sh --desktop-user $u makes it): ACL part skipped, run again after"
    acl=0
  fi

  # --- unused places: made as the user (what a user makes cannot harm root), then locked
  for rel in "${HOME_LOCK_DIRS[@]}" "${HOME_LOCK_FILES[@]}"; do
    f=$HOME_HL/$rel
    home_chain "$HOME_HL" "$rel" "$u" || { warn "$f: a link or not $u's on the way: skipped, look at it"; continue; }
    if [[ -e $f ]]; then continue; fi
    if [[ " ${HOME_LOCK_DIRS[*]} " == *" $rel "* ]]; then
      runuser -u "$u" -- mkdir -p -m 0700 -- "$f"
    else
      runuser -u "$u" -- mkdir -p -- "$(dirname "$f")"
      case $rel in
        .inputrc) printf '$include /etc/inputrc\n' ;;
        .bashrc|.bash_profile|.bash_logout) if [[ -f /etc/skel/$rel ]]; then cat "/etc/skel/$rel"; fi ;;
      esac | runuser -u "$u" -- tee -- "$f" >/dev/null
      runuser -u "$u" -- chmod 0640 -- "$f"
    fi
    changed "made ${f#"$HOME_HL"/}"
  done

  # --- read access for the watch: x on every folder on the way, r-x on the folders
  if (( acl )); then
    for e in "${HOME_LOCK_DIRS[@]}" "${HOME_LOCK_FILES[@]}" "${HOME_WATCH_DIRS[@]%%:*}"; do
      d=$(dirname "$e")
      while [[ $d != . ]]; do ways[$d]=1; d=$(dirname "$d"); done
    done
    acl_give "$u" "" x
    for rel in $(printf '%s\n' "${!ways[@]}" | sort); do
      f=$HOME_HL/$rel
      [[ -d $f && ! -L $f ]] && home_chain "$HOME_HL" "$rel" "$u" || continue
      acl_give "$u" "$rel" x
    done
    for e in "${HOME_LOCK_DIRS[@]/%/:3}" "${HOME_WATCH_DIRS[@]}"; do
      rel=${e%%:*} depth=${e##*:}
      f=$HOME_HL/$rel
      [[ -d $f && ! -L $f ]] && home_chain "$HOME_HL" "$rel" "$u" || continue
      while IFS= read -r -d '' p; do
        acl_give "$u" "${p#"$HOME_HL"/}" r-x
      done < <(runuser -u "$u" -- find "$f" -maxdepth "$((depth - 1))" -type d -print0)
    done
  fi

  # --- lock: the folders with what is in them (files; links cannot be, their folder holds
  # them), the files
  for rel in "${HOME_LOCK_DIRS[@]}"; do
    f=$HOME_HL/$rel
    [[ -d $f && ! -L $f ]] && home_chain "$HOME_HL" "$rel" "$u" || continue
    while IFS= read -r -d '' p; do
      hl_lock "$u" "${p#"$HOME_HL"/}"
    done < <(find "$f" -mindepth 1 \( -type f -o -type d \) -print0)
    hl_lock "$u" "$rel"; n_l=$((n_l + 1))
  done
  for rel in "${HOME_LOCK_FILES[@]}"; do
    f=$HOME_HL/$rel
    [[ -f $f && ! -L $f ]] && home_chain "$HOME_HL" "$rel" "$u" || continue
    hl_lock "$u" "$rel"; n_l=$((n_l + 1))
  done
  for e in "${HOME_WATCH_DIRS[@]}"; do [[ -d $HOME_HL/${e%%:*} ]] && n_w=$((n_w + 1)); done
  log "home of $u: $n_l start places immutable (change one: sudo chattr -i <path>, then this"
  log "  section again); $n_w in use, watched by sectop (sectop-home@$u, group $grp untouched)"
  if (( acl )); then
    log "first list / after a change: sudo ./install.sh --home-accept (sectop clone, as the admin)"
  fi
}

## Not CIS (NIST SP 800-92: protect the integrity of the logs): forward-secure seals of the
## journal files and the audit logs. Fedora's systemd has no journal sealing
## (built without gcrypt) and there is no second machine to send the logs to, so
## /usr/local/sbin/logseal does what Schneier and Kelsey describe (ACM TISSEC 1999): every
## 15 min (logseal.timer) a MAC under the key K_i over what the logs got since the seal
## before, then K_(i+1) = SHA-256(K_i) and K_i overwritten. K_0 only on an offline drive:
## root later cannot remake an earlier seal, a changed sealed part shows in
## `sudo logseal verify <folder on the drive>`. The chain starts by hand:
## `sudo logseal init <folder on the drive>` (the drive mounted by root on the text console,
## unplugged right after). Before that the timer finds no key and does nothing.
## Every week (CIS Controls v8.1 8.11): `sudo logseal-check` on the text console: the drive
## (label LOGSEAL) mounted for root only, logseal verify + a checkpoint, unmounted.
sec_logseal() {
  local src f tool=/usr/local/sbin/logseal c0
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/integrity"
  for f in logseal logseal-check.sh logseal.service logseal.timer; do
    [[ -f $src/$f ]] || die "$src/$f missing (run from the repo)"
  done
  c0=$(section_changes)
  write_file "$tool" 0755 < "$src/logseal"
  write_file /usr/local/sbin/logseal-check 0755 < "$src/logseal-check.sh"
  write_file /etc/systemd/system/logseal.service 0644 < "$src/logseal.service"
  write_file /etc/systemd/system/logseal.timer 0644 < "$src/logseal.timer"
  (( $(section_changes) == c0 )) || systemctl daemon-reload
  enable_unit logseal.timer now || warn "enable logseal.timer failed: no seals"
  if [[ ! -e /var/lib/logseal/key ]]; then
    log "no seal chain yet: sudo logseal init <folder on the offline drive> (README, logseal)"
  fi
}

## Not CIS here, CIS for the scanner: AIDE (CIS "AIDE installed", "filesystem integrity
## regularly checked"; scap-security-guide aide_*) + the root drift check (review
## 2026-11-17, D-U1; scope 2026-11-22). Package layered by hand first (rpm-ostree install
## aide, reboot). /etc/aide.conf from integrity/aide.conf (scope + why: in that file),
## /usr/local/sbin/harden-check, aidecheck.service + .timer (5 min after boot, daily),
## SELinux module harden_aide_efi (aide may stat the EFI partition's file system). The
## first run builds the database = the baseline. Every later change of a watched file,
## also one by this script, stays yellow in sectop until the admin accepts it:
## sudo harden-check --accept (counts per group, the unexplained ones paged, the full
## numbered list for the daily user, its code = new baseline). Never accepts by
## itself: a new aide.conf (other scope) is accepted the same way. Never fixes anything.
sec_integrity() {
  local src conf=/etc/aide.conf tool=/usr/local/sbin/harden-check state=/var/lib/harden-check
  local unit=/etc/systemd/system/aidecheck.service timer=/etc/systemd/system/aidecheck.timer
  local c0 f grp=root tmp db=/var/lib/aide/aide.db.gz conf_changed=0
  local polcopy=/etc/harden-workstation/harden_aide_efi.cil
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/integrity"
  if ! rpm -q aide >/dev/null 2>&1; then
    warn "aide not installed: rpm-ostree install aide, reboot, run again"
    return 0
  fi
  for f in aide.conf harden-check aidecheck.service aidecheck.timer harden_aide_efi.cil; do
    [[ -f $src/$f ]] || die "$src/$f missing (run from the repo)"
  done
  # local SELinux module: aide may stat the EFI partition's file system, nothing more
  # (integrity/harden_aide_efi.cil). Its copy in /etc/harden-workstation says what is in
  # the store: same copy + module listed = no change
  if ! semodule -l | grep -x harden_aide_efi >/dev/null || ! cmp -s "$src/harden_aide_efi.cil" "$polcopy"; then
    log "SELinux module harden_aide_efi (policy rebuild, about half a minute) ..."
    if semodule -i "$src/harden_aide_efi.cil"; then
      changed "SELinux module harden_aide_efi"
      write_file "$polcopy" 0644 < "$src/harden_aide_efi.cil"
    else
      warn "semodule -i harden_aide_efi.cil failed: aide's fstatfs on /boot/efi stays denied (warnings, AVCs)"
    fi
  fi
  # a config aide refuses never replaces the one in place (temp copy in /etc: a label
  # aide's SELinux domain may read)
  tmp=$(mktemp /etc/.aide.conf.XXXXXX)
  cat "$src/aide.conf" > "$tmp"
  if ! aide --config-check -c "$tmp" >/dev/null 2>&1; then
    aide --config-check -c "$tmp" 2>&1 | head -5 >&2 || true
    rm -f "$tmp"
    die "aide refuses $src/aide.conf: $conf kept"
  fi
  rm -f "$tmp"
  c0=$(section_changes)
  write_file "$conf" 0600 < "$src/aide.conf"
  (( $(section_changes) == c0 )) || conf_changed=1
  write_file "$tool" 0755 < "$src/harden-check"
  c0=$(section_changes)
  write_file "$unit" 0644 < "$src/aidecheck.service"
  write_file "$timer" 0644 < "$src/aidecheck.timer"
  (( $(section_changes) == c0 )) || systemctl daemon-reload
  # result folder: root writes, sectop's posture reads (no group sectop: root only)
  if getent group sectop >/dev/null; then grp=sectop; fi
  if [[ ! -d $state ]]; then
    install -d -m 0750 -o root -g "$grp" "$state"; changed "$state (0750 root:$grp)"
  else
    set_owner_mode "root:$grp" 0750 "$state"
  fi
  # everything this section writes in the scope comes before the first database: the
  # timer link, this section on the applied list (run_sections adds it again at the end:
  # no change then); a first check right after it has nothing to report
  enable_unit aidecheck.timer || warn "enable aidecheck.timer failed: no daily check"
  applied integrity
  if [[ ! -e $db ]]; then
    log "first AIDE database (about a minute) ..."
    "$tool" --init || die "harden-check --init failed: no database"
    changed "$db built (baseline)"
  elif (( conf_changed )); then
    warn "$conf changed: the database still has the old scope; sudo harden-check --accept lists what the new one adds, its code takes it"
  fi
  enable_unit aidecheck.timer now || warn "start aidecheck.timer failed: no daily check"
  # one check now (not a change: reads only, writes the result for sectop)
  log "aidecheck.service: aide --check + harden-check (about a minute) ..."
  if systemctl start aidecheck.service; then
    log "aidecheck.service: $(systemctl show -p Result --value aidecheck.service)"
    awk -F '\t' '$1 == "check" { printf "  %-15s %-7s %s\n", $2, $3, $4 }' "$state/result" 2>/dev/null || true
  else
    warn "aidecheck.service failed: journalctl -u aidecheck.service"
  fi
}

# ids_dir <path> <owner:group> <mode>: folder made or set to owner / mode (a change only then)
ids_dir() {
  if [[ ! -d $1 ]]; then
    install -d -m "$3" -o "${2%%:*}" -g "${2##*:}" "$1"; changed "$1 ($3 $2)"
  else
    set_owner_mode "$2" "$3" "$1"
  fi
}

# ids_file <src> <dst> <owner:group> <mode>: write_file, then owner (root:suricata = suricata
# reads, cannot change)
ids_file() {
  write_file "$2" "$4" < "$1"
  set_owner_mode "$3" "$4" "$2"
}

# ids_update_live: start harden-ids-update.service (oneshot: systemctl start waits for its
# end), its journal lines shown while it runs; returns the start's exit code
ids_update_live() {
  local t0 seen=0 n pid rc=0
  t0=$(date +%s)
  systemctl start harden-ids-update.service & pid=$!
  while :; do
    n=$(journalctl -q -u harden-ids-update.service --since "@$t0" -o cat --no-pager 2>/dev/null | wc -l)
    if (( n > seen )); then
      journalctl -q -u harden-ids-update.service --since "@$t0" -o cat --no-pager 2>/dev/null |
        tail -n +"$((seen + 1))" | cut -c1-160 | sed 's/^/      /'
      seen=$n
    fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 3
  done
  wait "$pid" || rc=$?
  return "$rc"
}

sec_ids() {
  # c0 / c1: change count before / after what needs a restart of a running suricata
  local src dst=/etc/suricata/harden-ids tool=/usr/local/sbin/harden-ids f c0 c1 rc t0 tmp
  local sd=/etc/systemd/system dropin=/etc/systemd/system/suricata.service.d/harden-ids.conf
  local disp=/etc/NetworkManager/dispatcher.d/91-harden-ids udev=/etc/udev/rules.d/91-harden-ids.rules
  local rules=/var/lib/suricata/rules logdir=/var/log/suricata/harden-ids
  src="$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/ids"
  if [[ $IDS != on ]]; then
    for f in harden-ids-update.timer suricata.service; do
      if unit_exists "$f" && [[ $(unit_state "$f") == enabled || $(systemctl is-active "$f" 2>/dev/null) == active ]]; then
        systemctl disable --now "$f" >/dev/null 2>&1 || warn "disable $f failed"
        changed "disabled $f"
      fi
    done
    log "IDS=$IDS: suricata and the rules timer off (files kept)"
    return 0
  fi
  if ! rpm -q suricata >/dev/null 2>&1; then
    warn "suricata not installed: rpm-ostree install suricata nmap, reboot, run this section again"
    return 0
  fi
  getent passwd suricata >/dev/null || die "no user suricata (made at boot by the package's sysusers file: reboot first)"
  for f in suricata.yaml local.rules update.yaml disable.conf harden-ids suricata-harden-ids.conf \
           harden-ids-update.service harden-ids-update.timer harden-ids-sync.service 91-harden-ids \
           91-harden-ids.rules harden-ids.logrotate; do
    [[ -f $src/$f ]] || die "$src/$f missing (run from the repo)"
  done

  # config: root writes, user suricata reads (suricata-update and suricata -T run as suricata)
  c0=$(section_changes)
  ids_dir "$dst" root:suricata 0750
  for f in suricata.yaml local.rules update.yaml disable.conf; do
    ids_file "$src/$f" "$dst/$f" root:suricata 0640
  done
  tmp=$(mktemp)
  printf '%s\n' "# written by harden-workstation.sh section ids (MULLVAD_VM_BRIDGES, BROWSEVM_*): read by harden-ids" \
    "vm_bridges = ${MULLVAD_VM_BRIDGES[*]}" \
    "browse_net = ${BROWSEVM_BRIDGE:+$BROWSEVM_NET.0/24}" > "$tmp"
  ids_file "$tmp" "$dst/ids.conf" root:suricata 0640
  rm -f "$tmp"
  # Fedora's reference.config, readable by user suricata (rules with reference: need it)
  [[ -r /etc/suricata/reference.config ]] || die "/etc/suricata/reference.config missing (suricata package?)"
  ids_file /etc/suricata/reference.config "$dst/reference.config" root:suricata 0640
  c1=$(section_changes)

  # state and logs: user suricata writes (rules, cache, eve.json)
  ids_dir "$logdir" suricata:suricata 0750
  for f in "$rules" /var/lib/suricata/update /var/lib/suricata/cache /var/lib/suricata/cache/sgh; do
    ids_dir "$f" suricata:suricata 0750
  done
  # classification.config: suricata-update writes the merged one; until then Fedora's
  # (suricata -T refuses a missing one)
  if [[ ! -e $rules/classification.config ]]; then
    for f in /etc/suricata/classification.config /usr/share/suricata/classification.config ""; do
      [[ -z $f || -r $f ]] && break
    done
    [[ -n $f ]] || die "no classification.config in /etc/suricata or /usr/share/suricata (suricata package?)"
    install -m 0640 -o suricata -g suricata "$f" "$rules/classification.config"
    changed "$rules/classification.config (Fedora's, until the first ET download)"
  fi
  for f in "$dst/local.rules" "$dst/suricata.yaml" "$rules/classification.config"; do
    runuser -u suricata -- test -r "$f" || die "user suricata cannot read $f (a parent folder's mode?)"
  done
  runuser -u suricata -- test -w "$logdir" || die "user suricata cannot write $logdir (mode of /var/log/suricata?)"

  # tool, units, hooks
  write_file "$tool" 0755 < "$src/harden-ids"
  f=$(section_changes)
  write_file "$dropin" 0644 < "$src/suricata-harden-ids.conf"
  (( $(section_changes) == f )) || c1=$((c1 + 1))   # a new drop-in: restart too
  write_file "$sd/harden-ids-update.service" 0644 < "$src/harden-ids-update.service"
  write_file "$sd/harden-ids-update.timer" 0644 < "$src/harden-ids-update.timer"
  write_file "$sd/harden-ids-sync.service" 0644 < "$src/harden-ids-sync.service"
  (( $(section_changes) == f )) || systemctl daemon-reload
  write_file "$disp" 0755 < "$src/91-harden-ids"
  f=$(section_changes)
  write_file "$udev" 0644 < "$src/91-harden-ids.rules"
  (( $(section_changes) == f )) || udevadm control --reload || true
  write_file /etc/logrotate.d/harden-ids 0644 < "$src/harden-ids.logrotate"

  # the network part (net.yaml) for this network; then the local rules through suricata -T
  f=$(cat "$dst/net.yaml" 2>/dev/null || true)
  rc=0; "$tool" sync --no-restart || rc=$?
  (( rc <= 1 )) || die "harden-ids sync failed (exit $rc)"
  # the policy's label, user part too: an older harden-ids left unconfined_u (sudo) here,
  # services write system_u, AIDE compares the whole label (2026-11-25)
  restorecon -F "$dst/net.yaml" 2>/dev/null || true
  # a new network part needs a restart too (not a change of this machine's config)
  [[ $f == "$(cat "$dst/net.yaml")" ]] || c1=$((c1 + 1))
  tmp=$(mktemp -d)
  if suricata -T -c "$dst/suricata.yaml" -S "$dst/local.rules" -l "$tmp" \
       --set detect.sgh-mpm-caching=no > "$tmp/out" 2>&1; then
    log "suricata -T: config + local.rules ok"
    rm -rf "$tmp"
  else
    grep -iE 'error|warn' "$tmp/out" | head -n 15 >&2 || tail -n 15 "$tmp/out" >&2
    rm -rf "$tmp"
    die "suricata -T refuses $dst/suricata.yaml or local.rules (lines above)"
  fi

  # ET Open: weekly timer; the first download now (live lines)
  if [[ $IDS_RULES_UPDATE == weekly ]]; then
    enable_unit harden-ids-update.timer now || warn "enable harden-ids-update.timer failed"
    if [[ ! -s $rules/suricata.rules ]]; then
      log "first ET Open download + suricata -T (as user suricata, through the tunnel, a few minutes) ..."
      if ids_update_live; then
        changed "$rules/suricata.rules (first ET Open download)"
      else
        warn "harden-ids-update.service failed: local rules only for now (journalctl -u harden-ids-update.service)"
      fi
    fi
  elif unit_exists harden-ids-update.timer && [[ $(unit_state harden-ids-update.timer) == enabled ]]; then
    systemctl disable --now harden-ids-update.timer >/dev/null 2>&1 || warn "disable harden-ids-update.timer failed"
    changed "disabled harden-ids-update.timer (IDS_RULES_UPDATE=$IDS_RULES_UPDATE)"
  fi

  # suricata: enabled, (re)started when its config or the network part changed
  enable_unit suricata.service || die "enable suricata.service failed"
  t0=$(date +%s)
  if systemctl is-active -q suricata.service; then
    if (( c1 > c0 )); then
      systemctl restart suricata.service; log "suricata restarted (config changed)"
    else
      t0=""
    fi
  else
    systemctl start suricata.service || warn "start suricata.service failed: journalctl -u suricata"
    changed "started suricata.service"
  fi
  # the rules compile before the capture starts (up to a minute or two with ET Open)
  if [[ -n $t0 ]]; then
    log "waiting for suricata's engine (up to 3 minutes) ..."
    for f in $(seq 1 36); do
      systemctl is-active -q suricata.service || break
      if journalctl -q -u suricata.service --since "@$t0" -o cat --no-pager 2>/dev/null |
           grep 'Engine started' >/dev/null; then
        log "suricata: engine started ($(( $(date +%s) - t0 )) s)"; break
      fi
      sleep 5
    done
  fi
  if ! systemctl is-active -q suricata.service; then
    warn "suricata.service not running (nothing to watch, or failed): journalctl -u suricata.service -b | tail -30"
  fi
  "$tool" status | sed 's/^/      /' || true
}

# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------
usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
  echo "Sections: ${SECTIONS[*]}"
}

# on_err: a command failed (set -e; -E: inside functions too). Says where, then the run
# stops (EXIT trap: summary). Command substitutions and pipeline parts run in a subshell:
# the line in the parent shell is reported (the subshell's command can mislead: under
# pipefail the last command of a pipe, not the one that failed)
on_err() {
  local rc=$1 line=$2 cmd=$3 fn=${FUNCNAME[1]:-main}
  (( BASH_SUBSHELL == 0 )) || return 0
  printf '\e[31m[x]\e[0m STOP: section %s, %s line %s, exit %s: %s\n' \
    "${CUR_SECTION:-none}" "$fn" "$line" "$rc" "$cmd" >&2
}

# on_exit: every end of a run (done, die, error): what each section changed, where it
# stopped, what did not run, the backups (none: no folder)
on_exit() {
  local rc=$1 s n total=0 i
  trap - ERR
  if [[ -z $CHANGE_LOG ]]; then exit "$rc"; fi
  printf '\n\e[1m== summary ==\e[0m\n'
  for s in "${DONE_SECTIONS[@]}"; do
    n=$(section_changes "$s"); total=$((total + n))
    if (( n )); then printf '  %-12s %s change(s)\n' "$s" "$n"; else printf '  %-12s no change\n' "$s"; fi
  done
  if (( rc != 0 )) && [[ -n $CUR_SECTION ]]; then
    n=$(section_changes "$CUR_SECTION"); total=$((total + n))
    printf '  %-12s STOPPED (exit %s), %s change(s) before the stop\n' "$CUR_SECTION" "$rc" "$n"
    for i in "${!RUN_LIST[@]}"; do
      [[ ${RUN_LIST[i]} == "$CUR_SECTION" ]] || continue
      if (( i + 1 < ${#RUN_LIST[@]} )); then printf '  not run: %s\n' "${RUN_LIST[*]:i+1}"; fi
      break
    done
  fi
  if [[ -d $BACKUP_ROOT ]]; then
    printf 'Backups: %s\n' "$BACKUP_ROOT"
  else
    printf 'Backups: none (nothing replaced or removed)\n'
  fi
  if (( rc == 0 && total > 0 )); then
    printf 'Reboot recommended (kernel modules, sysctl one-way switches, PAM).\n'
  elif (( rc != 0 )); then
    printf 'Stopped: fix the cause, then run the stopped section and the ones not run (undo: docs/rollback.md).\n'
  fi
  rm -f "$CHANGE_LOG"
  exit "$rc"
}

# applied <section>: on APPLIED_LIST once (sorted, no change when it is there)
applied() {
  local tmp
  if [[ -f $APPLIED_LIST ]] && grep -qxF -- "$1" "$APPLIED_LIST"; then return 0; fi
  tmp=$(mktemp)
  { echo "# sections of harden-workstation.sh run to the end here (harden-check reads it)"
    { if [[ -f $APPLIED_LIST ]]; then grep -v '^#' "$APPLIED_LIST" || true; fi; echo "$1"; } | sort -u
  } > "$tmp"
  mkdir -p "$(dirname "$APPLIED_LIST")"
  install -m 0644 "$tmp" "$APPLIED_LIST"
  rm -f "$tmp"
}

RUN_LIST=()

# root copies files from this repo (install, cp, cat, write_file): a symbolic link in it
# would make root copy or chmod a file outside it. Refused before any section; a link
# committed in git shows in a review as mode 120000, an ignored one shows nowhere.
no_links_in_repo() {
  local here link
  here=$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")
  link=$(find "$here" -path "$here/.git" -prune -o -type l -print -quit)
  [[ -z $link ]] || die "symbolic link in the repo: ${link#"$here"/} (root copies from here: remove it)"
}

main() {
  if [[ $# -eq 0 || ${1:-} == --list || ${1:-} == -h ]]; then usage; exit 0; fi
  [[ $EUID -eq 0 ]] || die "run with sudo"
  no_links_in_repo
  if [[ -z $TARGET_USER ]]; then warn "SUDO_USER is empty - user-specific steps will be skipped"; fi
  run_sections "$@"
}

# run_sections <section>... | all: each section and its changes; the summary comes when the
# shell ends (EXIT trap). A failed command stops the run (on_err: section, line, command)
run_sections() {
  local s n
  RUN_LIST=("$@")
  if [[ ${RUN_LIST[0]} == all ]]; then RUN_LIST=("${SECTIONS[@]}"); fi
  CHANGE_LOG=$(mktemp)
  # two runs in the same second: own folder (the summary looks for this run's folder)
  if [[ -e $BACKUP_ROOT ]]; then BACKUP_ROOT+="-$$"; fi
  trap 'on_err $? $LINENO "$BASH_COMMAND"' ERR
  trap 'on_exit $?' EXIT

  for s in "${RUN_LIST[@]}"; do
    printf '\n\e[1m== %s ==\e[0m\n' "$s"
    CUR_SECTION=$s
    case $s in
      sysctl)      sec_sysctl ;;
      modules)     sec_modules ;;
      coredump)    sec_coredump ;;
      journald)    sec_journald ;;
      gnome)       sec_gnome ;;
      sudo)        sec_sudo ;;
      pam)         sec_pam ;;
      pwage)       sec_pwage ;;
      su)          sec_su ;;
      accounts)    sec_accounts ;;
      polkit)      sec_polkit ;;
      services)    sec_services ;;
      guesttools)  sec_guesttools ;;
      loopback)    sec_loopback ;;
      cron)        sec_cron ;;
      sshd)        sec_sshd ;;
      auditd)      sec_auditd ;;
      audit-rules) sec_audit_rules ;;
      perms)       sec_perms ;;
      mic)         sec_mic ;;
      netprivacy)  sec_netprivacy ;;
      mullvad)     sec_mullvad ;;
      kvmlan)      sec_kvmlan ;;
      browsevm)    sec_browsevm ;;
      svirt)       sec_svirt ;;
      usbguard)    sec_usbguard ;;
      appunit)     sec_appunit ;;
      time)        sec_time ;;
      autoupdate)  sec_autoupdate ;;
      kargs)       sec_kargs ;;
      homelock)    sec_homelock ;;
      logseal)     sec_logseal ;;
      integrity)   sec_integrity ;;
      ids)         sec_ids ;;
      *)           warn "unknown section: $s" ;;
    esac
    n=$(section_changes)
    if (( n )); then
      log "$s: $n change(s):"
      awk -F '\t' -v s="$s" '$1 == s && !seen[$0]++ { print "      " $2 }' "$CHANGE_LOG"
    else
      log "$s: no change"
    fi
    if [[ " ${SECTIONS[*]} " == *" $s "* ]]; then DONE_SECTIONS+=("$s"); applied "$s"; fi
    CUR_SECTION=""
  done
}

# run when executed; tests source the file for its functions
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi

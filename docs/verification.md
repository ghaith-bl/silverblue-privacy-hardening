# Verification

Tests run after hardening + reboot. All passed.

## Daily tools

| Check | Command | Result |
|-------|---------|--------|
| VPN + kill switch | `mullvad disconnect`, `ping -c 3 archlinux.org` (then `mullvad connect`) | no connectivity (lockdown, expected) |
| VPN connected | `ping -c 3 archlinux.org` | 0% loss |
| VPN API outside the tunnel | `mullvad api-access list`; `mullvad disconnect && sleep 3 && mullvad api-access test 1`; `sudo hostfw counters \| grep out_vpn_api` (then `mullvad connect`) | only Direct enabled; `Success!`; `out_vpn_api` grows, no OUT-LEAK to the API address |
| VM SSH | `ssh toolkit-lab` | OK |
| VM internet | `curl -sI https://archlinux.org` | `HTTP/2 200` |
| VM lease, Allow LAN off | `mullvad lan get`; in the VM: `nmcli device status` | `block`; `enp1s0 ... connected` |
| kvmlan table | after a reboot: `systemctl is-active kvmlan`; `sudo nft list table inet kvmlan` | `active`; chains `kvm_in`, `kvm_out`, `ct mark set` only with `ct state new` |
| kvmlan routes | `ip rule` (connected and after `mullvad reconnect`, twice) | per bridge: 32701 `iif <bridge> lookup 1836018789`, 32702 `iif <bridge> unreachable`; Mullvad's own rules just before them (no priority given, the kernel picks), none lost |
| VM flows never marked | a VM session, then `sudo hostfw counters \| grep -E 'fwd_vm_(split\|mss)'`; `journalctl -k -g 'HFW-FWD-VM-LAN.*MARK=0x6d6f6c65'` | fwd_vm_split 0, fwd_vm_mss grows; no line |
| browsevm network | `sudo virsh net-info browse`; `sudo virsh net-dumpxml --inactive browse \| grep isolated`; `firewall-cmd --get-zone-of-interface=virbr-browse` (started); `sudo nft list set inet hostfw if_vm_iso`; `sudo firewall-cmd --permanent --policy=browsevm-to-host --list-all` | bridge `virbr-browse`, autostart no; `<port isolated='yes'/>`; `browsevm`; `virbr-browse`; services `dhcp`, one rich rule: DNS to `192.168.123.1` |
| browsevm guest port isolated | during a session: `bridge -d link show master virbr-browse` | the VM's `vnet` port: `isolated on` |
| VM via Mullvad | in the VM: `curl https://am.i.mullvad.net/connected` | `You are connected to Mullvad` |
| VM kill switch | `mullvad disconnect`; in the VM: `curl -sI -m 10 https://archlinux.org`; `mullvad connect`; again | fails; `HTTP/2 200` after connect |
| VM large download (MTU) | `curl -o /dev/null 'https://speed.cloudflare.com/__down?bytes=20000000'` | 20000000 bytes |
| Podman / kind | `podman ps`, `kubectl get nodes` | `Ready` |
| Speakers | `speaker-test -c 2 -t wav -l 1` | OK |

## Network flows (2026-11-24)

Attack from the lab VM (`virbr0`) against this laptop: `tests/net-flows.sh` (flow table in its
header). As the admin on the text console; the VM needs `nmap` (`sudo apt install nmap`), its sudo
asks once. Results: `$NET_FLOWS_DIR/<date-time>/` (report.txt, nmap -oG files, counters); the admin's home
is locked, so `NET_FLOWS_DIR=~/admin-inbox/net-flows` there (default `~/net-flows`).

| Check | Command | Expected |
|---|---|---|
| full run | `tests/net-flows.sh` (~10-15 min) | `0 FAIL`, exit 0 |
| quick run | `tests/net-flows.sh --quick` (top 1000 tcp, ~4 min) | `0 FAIL` |
| re-check saved results | `tests/net-flows.sh --evaluate <results dir>` | same report, no scan |
| laptop on `virbr0` | tcp all ports, source port 53, fragmented; udp top 100 + every UDP listener | open: `53/tcp`, `53/udp` only (dnsmasq); `67/udp` may answer |
| stateful filter | ACK scan top 1000 | no port `unfiltered` but `53/tcp` (conntrack picks up a lone ACK as new: `nf_conntrack_tcp_loose=1`) |
| laptop on the uplink / tunnel address | same scans | nothing open (dnsmasq binds `192.168.122.1` only; Mullvad's UDP socket unreachable) |
| LAN gateway | tcp 53 80 443 + ping from the VM | `filtered`, no answer; `fwd_vm_lan` grows |
| IPv6 | VM pings `ff02::1`; scans the laptop's link-local on `virbr0` / `vnet*` | only the VM answers; laptop link-local unreachable (no neighbour answer) or nothing open / closed |
| VM via the tunnel | `curl https://am.i.mullvad.net/connected` in the VM | connected; `fwd_vm_new` grows |
| counters | `out_leak out_lan out_dns out_split in_lan in_vpn fwd_in` | unchanged during the run |
| hostfw mode | `sudo hostfw status` | `enforce` |
| fixtures | `python3 -I -B -m unittest discover -s tests -p test_net_flows.py` (CI) | the evaluation, no scan |

## IDS (2026-11-24; numbers 2026-11-25)

| Check | Command | Expected |
|-------|---------|----------|
| package | `rpm -q suricata nmap` | versions (layered) |
| service | `systemctl status suricata`; `journalctl -u suricata -b \| grep -i 'engine started'` | active; engine started |
| watched | `sudo harden-ids status` | uplink + present VM bridges, never `wg0-mullvad`; capture sockets of user suricata on each; net.yaml up to date |
| rules | same | ET Open N rules (date), local rules 9 (host 2026-11-24: 69580 loaded, 27400 disabled by disable.conf, 26335 active) |
| local rules | `tests/ids-rules.sh` (no root, no network) | every check PASS |
| user | `ps -o user= -C Suricata-Main` | suricata |
| sandbox | `systemd-analyze security suricata.service harden-ids-update.service` | exposure lower than Fedora's unit (host: 4.6 / 1.7) |
| SELinux | `sudo ausearch -m AVC -ts boot -c Suricata-Main`; same `-c suricata-update` | none |
| RAM | `sudo harden-ids status` (memory now / peak); `systemctl show -p MemoryCurrent suricata` | host: 230 MiB RSS, cgroup 285-296 MiB, stable; the weekly rules update peaks at 588 MiB (its own unit) |
| CPU | `systemctl show -p CPUUsageNSec suricata` twice, a minute apart (no root) | host, steady state (30 min after start, Wi-Fi): 0.8 % of one core; start: rule compile, 11-15 s to engine started |
| follows the network | `journalctl -t harden-ids-dispatcher` after a Wi-Fi change; `sudo harden-ids status` | net.yaml written + suricata restarted / started (host 2026-11-24: offline -> new LAN in 5 s); offline: stopped |
| label | `ls -Z /etc/suricata/harden-ids/net.yaml`; `matchpathcon /etc/suricata/harden-ids/net.yaml` | the same (system_u:object_r:etc_t:s0): every writer restores the policy's label, so AIDE stays quiet on a new network |
| privacy | `sudo grep -cE '"(payload\|packet\|http\|dns\|tls)":' /var/log/suricata/harden-ids/eve.json` | 0 |

## Integrity (2026-11-22)

| Check | Command | Expected |
|-------|---------|----------|
| package | `rpm -q aide` | a version (layered) |
| config | `sudo aide --config-check -c /etc/aide.conf` | exit 0 |
| timer | `systemctl list-timers aidecheck.timer` | next run within a day |
| last run | `systemctl show -p Result aidecheck.service`; `sudo cat /var/lib/harden-check/result` | `success`; every `check` line `pass` after an accept |
| result mode | `stat -c '%a %U:%G' /var/lib/harden-check /var/lib/harden-check/result` | `750 root:sectop`, `640 root:sectop` |
| a change shows | `sudo touch /etc/harden-test && sudo systemctl start aidecheck.service` | sectop `harden-check` yellow, item `other + /etc/harden-test`; then `sudo rm /etc/harden-test`, start again: green |
| accept | `sudo harden-check --accept` (text console) | counts per group (other / greeter / update), the `other` items numbered page by page (`less`, no shell escape), the full numbered list in `/tmp/from-admin/aide-accept-<time>.txt` (0644 root, readable by the daily user); wrong code 3 times or `0` = nothing taken; the right code = new baseline, list kept in `/var/lib/harden-check/accepts/` (0600, last 20), check again |
| accept binds | change `aide.db.new.gz` while the code question waits (a second accept) | "changed while you read the list", nothing taken |
| change groups | `sudo harden-check --list` | one line per change: `update` / `greeter` / `other`, kind, path; after a log out / in: `greeter + /etc/systemd/system.control/user-<uid>.slice.d` (uid 60578-60705), its `50-*.conf` files |
| update group, old commit pruned | after an OS update whose old deployment is gone: `sudo harden-check --list` | first line `# note: ostree diff ... compared with /usr/etc instead`; an `/etc` file equal to its `/usr/etc` copy (content, type, mode, owner; no label / ACL / xattr change) and `55-privileged.rules` equal to `audit-privileged-sync --print` (root, not g/o writable) are `update`, `audit.rules` + `.prev` too |
| scanner | OpenSCAP `package_aide_installed`, `aide_build_database`, `aide_check_audit_tools` | pass (`aide_periodic_cron_checking`: false positive row) |

## Account split (2026-11-05)

`sudo tools/check-accounts.sh <admin> null` from the admin console, after a reboot:

| Check | Expected |
|-------|----------|
| wheel members | `<admin>` |
| mullvad members | `<admin>` |
| sectop: admin / daily | member / not a member |
| sectop-feed members / helper dir | `-` (none) / `null:sectop-feed 750` |
| live wheel / mullvad | no daily process holds it |
| sudo: daily / admin | not allowed / `(ALL) ALL` |
| root password | locked |
| gdm list | admin hidden |
| gdm password / gdm autologin | admin refused (pam_succeed_if) / unused: no automatic or timed login in `/etc/gdm/custom.conf` |
| gdm fingerprint, smartcard, switchable-auth | refuses every user (stub / pam_deny in its auth stack) |
| gdm launch-environment (INFO) | the greeter's own session |
| gdm methods | password only: switchable, passkey, web, smartcard off + locked |
| rc .bash_profile, .bashrc, .bash_logout, .inputrc | as `accounts/`, 640, immutable, sha256 (first 8) |
| start files | none of `.profile .bash_login .bash_completion .i18n .config/bash_completion` |
| frozen dirs | immutable: home, `.config`, `.local`, `.local/share`, `.config/systemd`, `.local/share/systemd`, `.local/share/flatpak` (those present) |
| code places | none of `.config/systemd/user`, `.local/share/systemd/user`, `.config/git`, `.config/environment.d`, `.local/share/bash-completion`, `.local/share/flatpak/exports` |
| writable dirs (INFO) | folders already inside (results, clones, caches) |
| home admin / home null | `700 <admin>` / `700 null` |
| sysusers admin / daily | `m <admin> sectop` / no line |
| mullvad lockdown | on |
| path local/bin, local/sbin | root-owned, not group/world writable (a file the daily user owns there runs with the admin's rights) |
| unit sectop, sectop-net, sectop-user@null, sectop-home@null, sectop-whois | active |
| aging admin / null (INFO) | `min days 1, max days 365` each |
| summary | `0 FAIL` |

| Check | Command | Expected |
|-------|---------|----------|
| daily user has no sudo | as null: `sudo -v` | `may not run sudo`, line in `/var/log/sudo.log` |
| admin not in GDM | GDM user list; typing the admin name at GDM | not listed; refused |
| admin on the console | Ctrl+Alt+F3, admin login, `sudo -v` | OK |
| admin PATH | as the admin: `bash -lc 'echo $PATH'` | `/usr/local/bin:/usr/bin:/usr/local/sbin:/usr/sbin` |
| admin shell files locked | as the admin: `echo 'alias sudo=x' >> ~/.bashrc`; `mv ~/.bashrc ~/b`; `touch ~/.bash_completion`; `mkdir ~/.config/systemd` | `Operation not permitted` each |
| GDM methods | `DCONF_PROFILE=gdm dconf read /org/gnome/login-screen/enable-switchable-authentication`; `DCONF_PROFILE=gdm dconf list-locks /org/gnome/login-screen/` | `false`; the `enable-*-authentication` keys + `disable-user-list` |
| helper channel | `ls -ld /run/sectop-user/null; ls -l /run/sectop-user/null` | `null sectop-feed` 0750, `socks.json` 0640 |
| daily user can't read sectop | as null: `cat /run/sectop/state.json` | Permission denied |
| discovery ports dropped inbound | `sudo nft list chain inet hostfw input \| grep -c in_disco`; later `sudo hostfw counters \| grep in_disco` | `2`; in_disco grows on a LAN with phones / TVs (mDNS, SSDP) |
| split tunneling blocked | as null: `mullvad-exclude curl -m 10 https://am.i.mullvad.net/connected`; `sudo hostfw counters \| grep out_split` | fails fast; out_split grows, `HFW-OUT-SPLIT` with UID=1000 |

## Hardening in effect

| Check | Command | Expected |
|-------|---------|----------|
| second run changes nothing | the same sections again (`sudo ADMIN_USER=<admin> DAILY_USER=<daily> ./harden-workstation.sh <sections>`) | `no change` per section, summary `Backups: none`, no new folder in `/var/backups/hardening/` |
| a failed command is reported | (sandbox / VM) a section with a missing tool, e.g. no `ip` for `browsevm` | `STOP: section browsevm, sec_browsevm line N, exit 127: have=$(ip ...)`, summary: stopped section, `not run:` list |
| tailoring matches the deviations | `python3 -I -B -m unittest discover -s tests -p test_tailoring.py` (CI runs all tests) | `OK`: every entry of `compliance/tailoring.xml` has a row in `docs/deviations.md`, every row matches the file |
| tailored scan | `compliance/README.md` (plain and tailored, as root) | tailored: only backlog rules fail (listed in `compliance/scan-summary.md`); a new fail = a change or a scanner update to look at |
| audit rules loaded | `sudo auditctl -l \| wc -l` | 53 + two per setuid program (since 2026-11-21: path rules once per arch; this host: 105 with 26 programs; changes with the setuid list) |
| setuid / setgid audited | `sudo auditctl -l \| grep -c 'key=privileged'` | twice `find /usr -xdev -type f \( -perm -4000 -o -perm -2000 \) \| wc -l` (one rule per arch each) |
| setuid list at boot | `systemctl show -p After audit-rules.service \| grep -o audit-privileged-sync`; `journalctl -b -u audit-privileged-sync.service -o cat` | `audit-privileged-sync`; `... no change (N programs)` or `written (N programs)` with `new:` / `gone:` lines after an update |
| setuid list kept on a failed scan | (sandbox) `python3 -I -B -m unittest discover -s tests -p test_audit_rules.py` | `OK`: empty or failed scan exits 1, old file kept; a path an audit rule cannot carry is skipped and named |
| path rules per arch | `sudo auditctl -l \| grep -- '-F path=' \| grep -vc 'arch=b'` | `0` |
| usermod rule | `readlink -f /usr/sbin/usermod` | `/usr/bin/usermod` (the rule's path `/usr/sbin/usermod` reaches the program) |
| guesttools | `rpm-ostree status --booted --json \| grep -A5 requested-base-removals`; `rpm -q open-vm-tools open-vm-tools-desktop spice-vdagent`; `ls /etc/xdg/autostart \| grep -iE 'vmware\|vbox\|spice'` | the three names listed; `not installed` each; no autostart file |
| unused packages | `rpm -q ibus-typing-booster`; `pgrep -f typing-booster` (after the reboot) | `not installed`; nothing |
| audit rules locked | `sudo auditctl -s \| grep enabled` | `enabled 2` |
| lock refuses changes | `sudo auditctl -w /tmp -p wa -k test`; `sudo auditctl -l \| wc -l` | error; count unchanged |
| audit at boot | `grep -o 'audit[^ ]*' /proc/cmdline` | `audit=1`, `audit_backlog_limit=8192` |
| syscall auditing on | `sudo auditctl -l \| grep -c 'never,task'` | `0` |
| audit log ring | `sudo grep -e ^max_log_file -e ^num_logs /etc/audit/auditd.conf` | `max_log_file = 32`, `num_logs = 40`, `max_log_file_action = ROTATE` |
| identity watch | `sudo touch /etc/passwd; sudo ausearch -k identity -ts recent -i` | event with `auid=<user>` |
| hostname syscall | `sudo hostname "$(hostname)"; sudo ausearch -k system-locale -ts recent -i` | `syscall=sethostname` |
| SELinux policy watch | `sudo touch /etc/selinux/config; sudo ausearch -k MAC-policy -ts recent -i` | event |
| journal not forwarded | `systemd-analyze cat-config systemd/journald.conf \| grep ForwardToSyslog`; `ls /etc/systemd/journald.conf` | `ForwardToSyslog=no` (90-cis.conf); no such file (one place per setting) |
| no login user list | `DCONF_PROFILE=gdm dconf read /org/gnome/login-screen/disable-user-list`; `ls /etc/dconf/db/distro.d/` | `true`; no `90-cis-hardening` (db `gdm` only) |
| sysctl | `sysctl kernel.yama.ptrace_scope kernel.kexec_load_disabled fs.suid_dumpable` | `PTRACE_SCOPE`, `1`, `0` |
| sysctl: every key | the section itself (2026-12-05): after `sysctl --system` it reads every key of `/etc/sysctl.d/90-hardening.conf` live (`sysctl -n`) | `sysctl: all N keys live as ... says`; a key that differs or is missing stops the section, named with wanted vs live |
| sysctl: attack surface | `sysctl kernel.io_uring_disabled dev.tty.ldisc_autoload fs.protected_fifos fs.protected_regular kernel.sysrq kernel.warn_limit kernel.oops_limit` | `2`, `0`, `2`, `2`, `0`, `100`, `100` |
| sysctl: mmap bits | `sudo sysctl vm.mmap_rnd_bits vm.mmap_rnd_compat_bits` (root only, 0600) | `32`, `16` |
| password quality | `echo 'Password123' \| pwscore`; `grep -E '^(minlen\|minclass\|dictcheck)' /etc/security/pwquality.conf` | rejected (< 15 chars); `15`, `4`, `1` |
| faillock | `faillock --user "$USER"` | empty table |
| faillock settings | `grep -vE '^#\|^$' /etc/security/faillock.conf`; `ls -dZ /var/log/faillock` | `deny = 3`, `fail_interval = 900`, `unlock_time = 900`, `dir = /var/log/faillock`, `silent`, `audit`, `even_deny_root`; `root root ... faillog_t` |
| su adds no failure | as null: `su -c true <admin>` (any input), then `sudo faillock --user <admin>` | `Permission denied` at once, no password prompt; no new record |
| polkit, daily user (desktop terminal) | `pkcheck --action-id org.freedesktop.udisks2.loop-setup --process $$; echo $?`, same with `org.freedesktop.udisks2.filesystem-mount` | `1` (refused, no prompt); `0` |
| polkit, admin (text console) | `pkcheck --action-id org.projectatomic.rpmostree1.upgrade --process $$; echo $?` | `2` (password needed) |
| polkit files | `sudo harden-check --accept-polkit` | `nothing changed since the last accept` |
| small cleanups | `systemctl --global is-enabled mpris-proxy.service`; `authselect current`; `gsettings get org.gnome.system.dns_sd display-local` (schema of gvfs, path `/org/gnome/system/dns-sd/`) | `masked`; no `with-mdns4` / `with-mdns6`; `'disabled'` (locked) |
| bridge helper | `cat /etc/qemu/bridge.conf`; as null: `/usr/libexec/qemu-bridge-helper --br=virbr0 --fd=0` | `deny all`; `access denied by acl file` |
| su blocked | `su -` | `Permission denied` |
| sudo works | `sudo -k && sudo true` | OK |
| sudo keeps no password | right after: `sudo -n true` | `a password is required` (timestamp_timeout=0) |
| sudo settings | `sudo sudo -l -U <admin> \| sed -n '/Matching Defaults/,/^$/p'` | `use_pty`, `logfile=/var/log/sudo.log`, `timestamp_timeout=0`, `!targetpw`, `!rootpw`, `!runaspw` |
| admin script, one sudo | `tools/admin-run.sh <name>.sh` (a script with `# admin-run: root`) | one password prompt; `/var/log/sudo.log`: one `COMMAND=/usr/bin/bash -c ...` line, then root lines for its sudo calls; a script without that line: `an older script`, not run |
| sudo log | `sudo tail -3 /var/log/sudo.log` | recent commands |
| microphone off | `wpctl status` | `Sources:` empty |
| location off | `gsettings get org.gnome.system.location enabled`; `gsettings writable org.gnome.system.location enabled`; `systemctl is-enabled geoclue.service` | `false`; `false` (locked); `masked` |
| GNOME privacy keys | `dconf list-locks /org/gnome/desktop/`; `gsettings get org.gnome.desktop.privacy remember-recent-files` | the 13 privacy / notifications keys + `location/enabled`, `datetime/automatic-timezone` (15); `false` |
| no XWayland | after a login: `pgrep -a Xwayland; systemctl --user show org.gnome.Shell@user.service -p ExecStart; echo "[$DISPLAY]"` | no Xwayland line; `--no-x11` in the start line; `[]` |
| journal one month | `systemd-analyze cat-config systemd/journald.conf \| grep MaxRetention`; `journalctl --list-boots \| head -2` | `MaxRetentionSec=1month`; first boot not older than about a month |
| no exposed listeners | `sudo ss -tulpn` | only localhost / `virbr0` / WireGuard |
| SSH server fully off | `systemctl is-enabled sshd.service sshd.socket sshd-unix-local.socket`; `grep -o 'systemd.ssh_auto=[^ ]*' /proc/cmdline`; `ss -xl \| grep -c ssh-unix-local`; `ssh -o BatchMode=yes .host true` | `masked` x3; `systemd.ssh_auto=no` (after the reboot); `0`; fails (no socket) |
| sshd config if ever on | `sudo sshd -T \| grep -E '^(passwordauthentication\|kbdinteractiveauthentication\|permitrootlogin\|allowgroups\|maxauthtries\|disableforwarding\|x11forwarding\|allowtcpforwarding\|allowagentforwarding) '` | `no`, `no`, `no`, `sshusers`, `3`, `yes`, `no`, `no`, `no` |
| printing off | `systemctl is-enabled cups.service cups.socket cups.path cups-browsed.service`; `sudo ss -tulpn \| grep -c ':631 '` | `masked` x4; `0` |
| mDNS + LAN firmware cache off | `systemctl is-enabled avahi-daemon.service avahi-daemon.socket passim.service`; `systemctl --failed --no-legend \| grep -c passim`; `fwupdmgr get-devices >/dev/null && echo ok` | `masked` x3; `0`; `ok` (fwupd works without passim) |
| Thunderbolt / USB4 port | `cat /sys/bus/thunderbolt/devices/domain0/{security,iommu_dma_protection}`; `boltctl domains`; `boltctl list --all` | `user`, `1`; `security: iommu+user`, `bootacl: 0/0`; only the host router (`type: host`) |
| loopback (firewalld) | `sudo firewall-cmd --zone=trusted --list-all` | `interfaces: lo`, 2 rich rules (127.0.0.1, ::1) |
| password age | `sudo chage -l <user>`; `grep -E '^PASS_(MAX\|MIN\|WARN)' /etc/login.defs` | `Minimum ... : 1`, `Maximum ... : 365`, `warning ... : 14` (both accounts); `365`, `1`, `14` |
| cron dir modes | `sudo stat -c '%a %n' /etc/cron.d /etc/cron.daily` | `700` (also after an rpm-ostree update + reboot) |
| hostfw modes | `sudo hostfw status`; `sudo hostfw noscope status` | `mode: enforce`, `noscope: enforce`, `boot mode: enforce`; `noscope mode: enforce  boot: enforce`, `watcher: active` |
| boot fails closed | `systemctl show NetworkManager -p Requires --value \| grep -c hostfw.service`; `systemctl is-enabled mullvad-early-boot-blocking`; `systemctl is-active mullvad-early-boot-blocking` | `1`; `enabled`; `active` (ran this boot) |
| Secure Boot | `mokutil --sb-state` | `SecureBoot enabled` |
| kernel lockdown | `cat /sys/kernel/security/lockdown` | `[integrity]` |
| kernel not tainted | `cat /proc/sys/kernel/tainted` | `0` |
| MOK keys | `mokutil --list-enrolled \| grep -i subject:` | Fedora Secure Boot CA only |
| modules signed | loop in [secure-boot.md](secure-boot.md) step 5 | no output |
| MAC not the real one | `ip -j link \| python3 -c 'import json,sys; [print(l["ifname"], "changed" if l.get("permaddr") else "same") for l in json.load(sys.stdin) if l.get("link_type")=="ether"]'` | connected interfaces `changed` |
| new MAC per connect | `cat /sys/class/net/*/address \| sha256sum \| cut -c1-12`, `nmcli radio wifi off; sleep 2; nmcli radio wifi on`, wait for connect, again | two different hashes |
| privacy defaults | `NetworkManager --print-config \| grep -E 'cloned-mac\|send-hostname\|client-id\|duid\|ip6-privacy'` | values of `90-privacy.conf` |
| no hostname in DHCP | `sudo -v`, then `sudo timeout 25 tcpdump -lni any -vv udp port 67 or udp port 68 2>/dev/null \| grep -E 'DHCP-Message\|Hostname \(12\), length\|FQDN' & sleep 3; nmcli radio wifi off; sleep 2; nmcli radio wifi on; wait` | `DHCP-Message` lines only |
| new network (profile default -1) | same test after `sudo nmcli con modify <active uuid> ipv4.dhcp-send-hostname -1 ipv6.dhcp-send-hostname -1`, then set `no` again | `DHCP-Message` lines only (NetworkManager does not send `localhost`) |
| hostname | `hostnamectl`; `cat /proc/sys/kernel/hostname` | `Static hostname: localhost`, no transient or pretty line; `localhost` |
| hostname from boot | `journalctl -b -o short-monotonic \| grep 'Hostname set to'`; `grep -o 'SYSTEMD_DEFAULT_HOSTNAME=[^ ]*' /proc/cmdline` | `<localhost>` only (first line < 1 s, initramfs); the arg |
| LLMNR / mDNS off | `resolvectl status \| grep -E 'LLMNR\|mDNS'` | only `-LLMNR -mDNS` |
| DNS only in the tunnel | `resolvectl dns`; `resolvectl status \| grep -ci fallback` | a server on `wg0-mullvad` only; `0` |
| no network DNS to resolved | `NetworkManager --print-config \| grep -E '^(dns\|systemd-resolved)='` | `dns=none`, `systemd-resolved=false` |
| IPv6 off in profiles | `for u in $(nmcli -g UUID,TYPE con show \| awk -F: '$2~/wireless\|ethernet/{print $1}'); do nmcli -g ipv6.method con show "$u"; done` | `disabled` per profile (`UPLINK_IPV6=off`) |
| new network (dispatcher hook) | `ls -l /etc/NetworkManager/dispatcher.d/50-netprivacy`; on the active Wi-Fi: `sudo nmcli con modify <uuid> ipv6.method auto ipv4.ignore-auto-dns no ipv6.ignore-auto-dns no ipv4.dhcp-send-hostname -1`, reconnect, `resolvectl dns`, after 10 s the same profile fields; `journalctl -b -t netprivacy-dispatcher`; `sudo ausearch -m avc -ts recent` | root 0755; DNS on `wg0-mullvad` only (also during the connect); `disabled`, `yes`, `0` again; one line `no DNS, no hostname in DHCP, IPv6 disabled; reapplied`; no AVC |
| no DNS in profiles | `for u in $(nmcli -g UUID,TYPE con show \| awk -F: '$2~/wireless\|ethernet/{print $1}'); do nmcli -g ipv4.dns,ipv4.ignore-auto-dns,ipv6.dns,ipv6.ignore-auto-dns con show "$u" \| paste -sd' '; done` | ` yes  yes` per profile |
| time: NTS only | `chronyc -N authdata` (sudo if denied); `chronyc -n sources` | 5 servers, Mode `NTS`, KE / Cook > 0; `^*` on one of them |
| time: synced | `chronyc tracking` | `Leap status : Normal`, small `System time` offset |
| time: no DHCP servers | `grep -E '^(pool\|sourcedir)' /etc/chrony.conf` | nothing |
| autoupdate: OS | `rpm-ostree status \| grep AutomaticUpdates`; `systemctl list-timers rpm-ostreed-automatic.timer` | `stage; rpm-ostreed-automatic.timer: last run ...`; a next run |
| autoupdate: staged | `rpm-ostree status` after a run with updates | a deployment marked `(staged)`; booted after the next reboot |
| autoupdate: Flatpak | `systemctl list-timers flatpak-update-system.timer`; `systemctl --user list-timers flatpak-update-user.timer` (daily user); `journalctl -u flatpak-update-system` | both timers listed; runs without errors |
| autoupdate: firmware metadata | `systemctl list-timers fwupd-refresh.timer`; `systemctl cat fwupd-refresh.timer`; `fwupdmgr get-remotes` | timer listed, next run within two days; drop-in `50-schedule.conf` with `OnCalendar=*-*-1/2`; `lvfs` enabled, recent metadata |
| autoupdate: no firmware reports | `fwupdmgr --no-unreported-check get-remotes \| grep -E 'Report URI\|Automatic'`; `grep -h ReportURI /etc/fwupd/remotes.d/*.conf` | no `Report URI` line; only commented `#ReportURI=` lines |
| revocation list (dbx) current | `fwupdmgr get-updates` | no `UEFI dbx` update left (see secure-boot.md) |
| browsevm kiosk | `sudo browsevm/browsevm.sh report` (VM off) | `BROWSER brave`; `seuser web: user_u`, `kiosk id -Z: user_u:user_r:user_t:s0`, every process of web `user_t` (`(sd-pam)` `init_t`), tty1 `user_tty_device_t`; AVC only `/dev/udmabuf`; `BRAVE-PROFILE present` |
| browsevm isolation | `BROWSEVM_REPORT_SECS=480 BROWSEVM_REPORT_PROBE="192.168.123.1:53 192.168.122.1:53 192.168.123.1:22 <lab VM>:22 <gateway>:80" sudo -E browsevm/browsevm.sh report` (network `default` up) | `PROBE lateral 192.168.123.1:53 OPEN`, every other target `closed` / `timeout`; 30 rounds `mullvad-check ok`; hostfw counter `fwd_vm_lan` grows |
| browsevm VM on the host | during a session: `ps -eZ \| grep qemu`; `sudo ls -Z /var/lib/libvirt/browsevm-run/ /var/lib/libvirt/images/browsevm-base.qcow2`; `sudo virsh dumpxml browsevm \| grep -E 'clipboard\|filetransfer\|channel\|redirdev'` | `svirt_t` + its own MCS pair; overlay `svirt_image_t` + that pair, base `virt_content_t`; `copypaste='no'`, `enable='no'`, no channel / redirdev |
| browsevm viewer relay (beta) | after a session: `journalctl -t browsevm -n 5` | `viewer end: exit 0, relay 1, sandbox 1, <s> s; viewer->desktop max <n> KiB, longest wait <t> s; ... end: viewer closed`; no `Error flushing display` while the relay is on |
| browsevm viewer sandbox (beta) | during a session: `p=$(pgrep -n -x remote-viewer)`; `readlink /proc/$$/ns/net /proc/$p/ns/net`; `grep NoNewPrivs /proc/$p/status`; `tr '\0' '\n' < /proc/$p/environ \| grep -E '^(DISPLAY\|WAYLAND_DISPLAY\|DBUS)'` | two different `net:[...]`; `NoNewPrivs: 1`; no line |
| browsevm launcher notes | `cat /var/lib/browsevm/check.info`; `ls -l /var/lib/browsevm/` | `checked <epoch> same` (or `newer` while a rebuild is due), `last-ok <epoch>`, `brave-browser: base <v>, repository <v>: same`; both files `-rw-r--r--` root. A start with a fresh base: no note |
| browsevm update | `systemctl list-timers browsevm-update.timer`; `journalctl -u browsevm-update.service`; `cat /var/lib/browsevm/base.info` | next run within 6 h (`OnBootSec=10min`, `OnUnitActiveSec=6h`, `OnCalendar=*-*-* 00/6:00:00`); `nothing to do` or a rebuild with versions before / now |
| browsevm keys pinned | `sudo grep -a 'BROWSEVM: key' "$(cat /run/browsevm-last-build)"` after a build | `key brave pinned ok: <only pinned fingerprints>`, no other `key` line; no `MISMATCH`; `pkg mullvad-browser no` |
| browsevm image hardening | `sudo browsevm/browsevm.sh report` | `SEBOOL user_exec_content --> off`, `CAGE-LIMIT StartLimitBurst=5 ... OnFailure=browsevm-crashloop.service`, `SEMODULE browsevm_map present`, no `{map}` denial on home / tmp files, every `SYSCTL` = the file, `CMDLINE` has the kernel arguments, `IPV6 off`, `FIREWALLD active zone drop`; build line `brave lists baked: <n> components, checked ones 8 of 8`; `ADBLOCK-BAKED` >= 8; `ADBLOCK` catalog, resources, default list and the 5 lists with a component version and `baked <version>`, `after` = `ADBLOCK-FIRST-CHECK` (report run with probes: one web page opened); `RENDERERS` with every renderer `seccomp2` + `own-pidns` and at least one `jitless` renderer (the web page's) with `exec-anon 0`; policy `DownloadRestrictions:3` |
| browsevm viewer sound | as the daily user: `ls -l $XDG_RUNTIME_DIR/pulse/`; a session with sound | `browsevm` socket next to `native`; sound plays in the VM; record / load-module on that socket refused (tested from the daily user with libpulse) |
| AF_ALG off (kernel arg) | `grep -o 'initcall_blacklist=[^ ]*' /proc/cmdline` | `initcall_blacklist=af_alg_init` |
| AF_ALG socket fails | `python3 -I -c 'import socket; socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET)'` | `OSError: [Errno 97] Address family not supported by protocol` |
| hardening kargs | `grep -oE 'page_alloc.shuffle=[^ ]*\|rd.shell=[^ ]*\|rd.emergency=[^ ]*' /proc/cmdline` | `page_alloc.shuffle=1`, `rd.shell=0`, `rd.emergency=halt` |
| memory / DMA kargs | `grep -oE 'init_on_free=[^ ]*\|iommu.strict=[^ ]*' /proc/cmdline`; `journalctl -k -b -g 'mem auto-init\|TLB invalidation'` | `init_on_free=1`, `iommu.strict=1`; `heap free:on`, `strict mode` |
| KSPP kargs | `grep -oE 'hash_pointers=[^ ]*\|proc_mem.force_override=[^ ]*\|module.sig_enforce=[^ ]*\|debugfs=[^ ]*\|bdev_allow_write_mounted=[^ ]*' /proc/cmdline` | the five args |
| IOMMU kargs | `grep -oE 'intel_iommu=[^ ]*\|amd_iommu=[^ ]*\|iommu.passthrough=[^ ]*\|efi=[^ ]*' /proc/cmdline` | `intel_iommu=on` (AMD: `amd_iommu=force_isolation`), `iommu.passthrough=0`, `efi=disable_early_pci_dma` |
| IOMMU on | `ls /sys/class/iommu`; `sudo journalctl -k -b -g 'DMAR: IOMMU enabled\|AMD-Vi'` | `dmar0` (or more); the line |
| IRQ remapping | `sudo journalctl -k -b -g 'remapping'`; `grep -c 'IR-' /proc/interrupts` | `Enabled IRQ remapping in x2apic mode` (AMD: `Interrupt remapping enabled`); more than 0 |
| IOMMU groups | `cat /sys/kernel/iommu_groups/*/type \| sort \| uniq -c` | only `DMA` (not `identity`, not `DMA-FQ`) |
| early PCI DMA off | `grep -o 'efi=[^ ]*' /proc/cmdline` (the EFI stub prints to the firmware console, not the kernel log); boot, LUKS unlock, USB keyboard at GDM, Wi-Fi, NVMe | `efi=disable_early_pci_dma`; all work |
| 32-bit off | `sudo tools/ia32.sh status`; `sudo journalctl -k -b -g '32-bit emulation'` after it | `this boot: kernel arg says off, a 32-bit test program: off`, `next boot: off`; `32-bit emulation disabled. You can reenable with ia32_emulation=on`. Switched on for a 32-bit program: both `on`, sectop row `ia32-off` warn |
| debugfs off | `grep -c debugfs /proc/mounts`; `test -d /sys/kernel/debug && echo present \|\| echo absent` | `0`; `absent` (sys-kernel-debug.mount skipped by its condition, not failed) |
| io_uring refused | `python3 -I -c 'import ctypes; l = ctypes.CDLL(None, use_errno=True); print(l.syscall(425, 1, ctypes.create_string_buffer(120)), ctypes.get_errno())'` | `-1 1` (EPERM) |
| io_uring tries since boot | `sudo ausearch -k io-uring -ts boot -i \| grep -o 'exe=[^ ]*' \| sort \| uniq -c` | only the test above (python3) |
| page allocator shuffle | `sudo cat /sys/module/page_alloc/parameters/shuffle` (root only, 0400) | `Y` |
| GRUB password | `sudo test -f /boot/grub2/user.cfg && echo set`; menu: `e` on an entry | `set`; asks user `root` + password; plain boot asks nothing |
| kargs in every boot entry | `sudo grep -h '^options' /boot/loader/entries/*.conf` | the same args on every line (after a kargs change: from the next OS update on; host 2026-11-18: both entries) |
| AF_ALG tries since boot | `sudo ausearch -k af-alg -sc socket -ts boot -i \| grep -o 'exe=[^ ]*' \| sort \| uniq -c` | only the test above (python3) |
| unowned / world-writable | `sudo find / -xdev \( -nouser -o -nogroup \)` etc. | none |
| USBGuard on | `systemctl is-enabled usbguard; systemctl is-active usbguard` | `enabled`, `active` |
| usbguard-dbus gone | `rpm -q usbguard-dbus` | `package usbguard-dbus is not installed` |
| usbguard CLI root only | `usbguard list-devices` (no sudo) | refused |
| USB keyboard / mouse before login | reboot, type at the login screen | internal + external keyboard and mouse work (rules in rules.conf) |
| new device blocked | plug a flash drive; `sudo usbguard list-devices --blocked` | listed as `block`, not in Files |
| flash drive allowed | `sudo usb-allow-storage`, answer `y` | `storage only`, allowed, shows in Files |
| allow until unplugged | unplug, plug again; `sudo usb-allow-storage`, answer `n` | new id, still blocked |
| Brave in its own unit | open Brave from the menu; `for p in $(pgrep -x brave); do cat /proc/$p/cgroup; done \| sort \| uniq -c` | `app-brave\x2dbrowser@<pid>.service` (main process: `app-org.chromium.Chromium-<pid>.scope`, Chromium moves itself); none in `org.gnome.Shell@user.service` |
| GNOME usb-protection off | `gsettings get org.gnome.desktop.privacy usb-protection; gsettings writable org.gnome.desktop.privacy usb-protection` | `false`, `false` |

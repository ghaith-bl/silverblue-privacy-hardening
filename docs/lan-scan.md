# LAN device and port scan (`tools/lan-scan.py`)

## 1. Purpose

The tool answers two questions about the local network the laptop is attached to:
which devices are present (and which are new since the last scan), and which network
services those devices expose. The second answer is meant to be acted on: each risky
service is reported together with a plain-language recommendation that can be passed
on to the person responsible for the network.

Part 1 (discovery, 2026-11-27) and part 2 (port / service scan, 2026-11-29) share one
tool, one consent model and one data store.

## 2. Authorization and scope

A port scan is an active test of systems. It is performed only with the authorization
of the network's owner, as recommended for any security test (NIST SP 800-115,
section 6 and appendix B, rules of engagement); scanning a network without that authorization may
be unlawful. The tool enforces the question, not the answer: the first scan of a
network asks

    1  yes, the owner agrees: scan, and remember this network
    2  yes, this time only (best for someone else's network: nothing kept)
    0  stop, scan nothing

Option 2 is intended for networks of relatives or friends who agreed to a single check:
the report is shown on screen and nothing about their devices is stored.

The scan is limited to the laptop's own IPv4 subnet (RFC 1918, a /22 or smaller), to the
devices that answered the ARP ping, and to well-known TCP / UDP ports. No credentials are
tried, no vulnerability is exploited, no NSE script other than version detection runs.

## 3. Usage

    sudo tools/lan-scan.py                    # discovery only
    sudo tools/lan-scan.py --ports            # discovery + quick port scan of every device
    sudo tools/lan-scan.py --ports ADDRESS    # discovery + quick port scan of one device
    sudo tools/lan-scan.py --thorough ADDRESS # discovery + full TCP port scan of one device
    sudo tools/lan-scan.py --router-tool      # start the local router tool's unit (not in this repo)
    sudo tools/lan-scan.py --restore          # close a window left open (normally automatic)

Run as the admin, from this repository's clone (nmap is layered: docs/ids.md).
Before a port scan the tool lists every change it is about to make and asks again
(`1 go` / `0 stop`).

| plan | TCP | UDP | detection | per device | window |
|---|---|---|---|---|---|
| quick | top 1000 | top 50 | `-sV --version-light`, `-O --osscan-limit` | 10 min | 15 min |
| thorough | 1-65535 | top 200 | `-sV`, `-O` | 40 min | 45 min |

"Top" means the most frequent ports in nmap's `nmap-services` table. Common options:
`-sS -sU -Pn -n -T4 --max-retries 2 --send-ip -e <uplink>`; all devices of a run are
scanned in one nmap process, in parallel.

## 4. Preconditions (the tool refuses otherwise)

- root; hostfw in enforce mode; Mullvad connected; an IPv4 default route whose
  interface is neither a tunnel nor a bridge; a private subnet of /22 or smaller; an
  ARP entry for the router.
- Port scans in addition: the uplink's firewalld zone is `drop` or `block`; the loaded
  hostfw ruleset has the scan sets; `lan-scan-restore.service` is installed, enabled
  and the current version (it stops `lan-scan-nmap-*.service`; an older file stops the
  scopes of earlier versions: `sudo firewall/hostfw.sh install`); Mullvad's local
  network sharing setting is readable.

## 5. Method

### 5.0 nmap without root (least privilege)

nmap parses answers from devices that may be hostile, so a flaw in its parsers must
not give root (CWE-250; audit 2026-12-05). The tool itself runs as root (it changes
hostfw and Mullvad for a scan), nmap does not: every nmap run is a transient systemd
service of its own, `lan-scan-nmap-<stamp>-arp.service` (discovery) or
`-ports.service` (port scan), started with `systemd-run --pipe --wait`:

- `DynamicUser=yes`: a throwaway user that exists only while the service runs.
- `AmbientCapabilities=` and `CapabilityBoundingSet=` `CAP_NET_RAW CAP_NET_ADMIN`
  only: raw sockets for ARP, SYN, UDP and OS probes; nmap runs with `--privileged`.
- `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `PrivateDevices=yes`, the kernel / cgroup / clock / hostname protections,
  `ProtectProc=invisible`, `RestrictNamespaces=yes`, `RestrictSUIDSGID=yes`,
  `LockPersonality=yes`, `SystemCallFilter=@system-service`,
  `RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_NETLINK AF_UNIX`.
- `IPAddressDeny=any` + `IPAddressAllow=<subnet>`: IP only to the scanned subnet (ARP
  is not IP and is not affected); `RuntimeMaxSec`: the scan's time limit + 60 s.
- No writable path: nmap writes its XML to stdout (`-oX -`, which also turns its
  screen output with MACs off). With `--pipe` the service gets the tool's descriptors:
  stdout is a root-only file the tool opened. Every file handed over (stdout, stderr,
  the "this time only" directory) is in `/run/lan-scan/work` (root 0700), never in
  `/tmp`: systemd (`init_t`) may not use a file root made in `/tmp` from the admin's
  sudo (`user_tmp_t`); the kernel drops it from the D-Bus message and systemd drops off
  the bus (host 2026-12-06).
- Started through `python3 -I -B -c <wrapper>`: the wrapper waits for `go` on stdin
  (port scan: until the hostfw window is open), then becomes `/usr/bin/nmap` (no
  other path). systemd runs python (`bin_t`) as `unconfined_service_t`, which executes
  nmap without an SELinux domain change; a change would be refused under
  `NoNewPrivileges` (as `hostfw-noscope.service`; the shell of
  `lan-scan-restore.service` runs as `initrc_t` and does transition, see its comment).
  No `MemoryDenyWriteExecute`: nmap's PCRE2 may use its JIT for `-sV`.
- While nmap runs, the tool prints its user id and capabilities (`/proc/<pid>/status`
  of the service's main process), e.g. `nmap runs as uid 6xxxx, capabilities
  net_admin net_raw`.

### 5.1 Discovery

`nmap --privileged -sn -PR -n -e <uplink> --max-retries 2 -oX - <subnet>`: an ARP ping. ARP is not IP, so
neither hostfw nor Mullvad's kill switch (both nftables `inet` tables) is involved and
nothing is opened. Report per device: address, `router` / `this laptop`, maker from the
MAC prefix or `random MAC` (locally administered bit), `first scan` / `known since` /
`NEW`, then the devices gone since the last scan.

### 5.2 Port and service scan

Both host firewalls block the LAN by design, so the scan needs a window. The window is
bound to the scan itself rather than to the whole system:

1. nmap is started as its own transient service (5.0),
   `system.slice/lan-scan-nmap-<stamp>-ports.service`, and waits until the window is
   open.
2. hostfw: the service's cgroup goes into set `lan_scan_cg`, the device addresses into set
   `lan_scan4`, both with a timeout equal to the window. Rule `out_lan_scan` accepts
   (and logs, `HFW-OUT-LAN-SCAN`) only packets from that cgroup to those addresses; it
   sits before the never-leave rules because a scan probes DNS, NetBIOS and SMB on
   purpose. Every other program keeps meeting `out_lan` (rejected in enforce mode).
3. Mullvad: its own table blocks the LAN as well. The tool sets "local network sharing"
   from `block` to `allow` for the scan and back afterwards. If the setting is already
   `allow` (the user's choice), it is left unchanged. Internet traffic stays in the
   tunnel throughout: the setting only concerns private address ranges, and the Mullvad
   app does not let traffic to public addresses leave outside the tunnel with it
   (Mullvad's response to TunnelCrack, 2023).
4. nmap sends IP packets through the kernel (`--send-ip`). Without it, nmap writes raw
   Ethernet frames, which pass no netfilter hook: the probes would bypass both firewalls
   and would not be counted. With it, every probe is filtered and counted
   (`out_lan_scan`).
5. Inbound policy is not changed. Replies are `established` / `related`; a new
   connection from the LAN still meets the uplink's `drop` zone.

### 5.3 Safety mechanisms

The Mullvad setting is the only change that would outlive the process, so it has three
independent ways back:

- `try` / `finally` in the tool, also on Ctrl-C, SIGTERM and SIGHUP;
- a transient systemd timer, `lan-scan-safety`, started before the change, which runs
  `lan-scan-restore.service` after the window plus 2 minutes;
- `lan-scan-restore.service` at boot (after `mullvad-daemon.service`), for a crash or a
  power loss during the scan.

A marker file (`/var/lib/hardening/lan-scan/mullvad-lan.restore`, root 0600) is written
before the change and removed only after `mullvad lan get` reports `block` again; the
unit acts only when it exists. All of the unit's steps run in one `/bin/sh -c`, and the
unit has no `NoNewPrivileges`: systemd starts the shell as `initrc_t`, and its exec of
`/usr/sbin/nft` is a domain transition to `iptables_t` that NoNewPrivileges forbids. A
first version (systemd's own exec of nft) failed with "Permission denied" (`SELINUX_ERR`
on the host); the one-shell version with NoNewPrivileges still failed, as an AVC
`nnp_transition` at every boot, and the nft steps were skipped without a word (host check
2026-12-01). Now nft runs in its own confined domain, and an nft that cannot run (exit
126 / 127) is logged. The hostfw sets need no such care: they expire by
themselves and are empty after every boot.

### 5.4 Router tool (`--router-tool`)

On a network where the devices cannot see each other, the router's own list of
connected devices is the only full list. Reading it is router-specific (its web API,
its login), so that part is a local tool kept outside this repository; this script only
gives it the same safe window as a port scan and never sees its login or secrets.

- The tool is a local systemd unit, `lan-scan-router-tool.service` (a oneshot, unit
  file in `/etc/systemd/system`). Secrets, if any, belong in the unit as systemd
  credentials (`LoadCredentialEncrypted=`), never in this script.
- Before anything changes, the unit's properties (`systemctl show`) must say: loaded
  from `/etc/systemd/system` (root's file, not writable by others, not a link), no
  drop-in other than the system's own (`/usr/lib/systemd`), `Slice=system-lanscantool.slice`,
  `Type=oneshot`, not root (`User=` or `DynamicUser=yes`), `NoNewPrivileges=yes`, no
  capabilities (`CapabilityBoundingSet=` and `AmbientCapabilities=` empty),
  `ProtectSystem=strict`, `IPAddressDeny=any` and `IPAddressAllow=` the router's
  address only. Otherwise: STOP, nothing changed.
- The same window as a port scan (consent, refusals, marker, safety timer, boot restore),
  for the router only, 2 minutes. A remembered network is required.
- The window holds before the unit's first packet: the slice is started first, its
  cgroup (`system.slice/system-lanscantool.slice`) goes into `lan_scan_cg`, then the unit
  is started (`systemctl start`, up to 2 minutes). At the end the slice is stopped (and
  the unit with it); `lan-scan-restore.service` stops it too.
- Output: the unit writes it to `/run/lan-scan/tool/out.jsonl`
  (`StandardOutput=truncate:`, opened by systemd as root; `UMask=0077` makes it 0600,
  in a root 0700 directory). This script reads it only when it is root's and not
  readable by others (otherwise STOP), then removes it.
- The output is untrusted (it comes from the router's answers): only JSON lines
  `{"line": "..."}`, at most 40, printable, 160 characters; MACs, words with 7 or more
  digits and words of 20 or more characters with a digit are masked (serial numbers,
  IMEIs, session ids, tokens). Other lines (the tool's errors) are counted, the first 5
  shown masked. Printed and kept root only (`<stamp>-router-tool.txt`).
- Device records (for sectop's devices box): the tool may also print one
  `{"device": {"ip", "mac", "name", "link", "net"}}` per device connected now and one
  `{"counts": {"active", "remembered"}}`. They do not count in the 40 lines and are
  never printed (only how many were kept and dropped). Each field is checked: an IPv4
  address in this network, a unicast MAC, a printable name of at most 32 characters (any
  script; no control or format characters), `link` one of `2.4GHz 5GHz 6GHz wifi lan -`,
  `net` one letter `A`-`Z` or empty (the tool's label for a Wi-Fi network, never its
  name). Bad records and repeated MACs are dropped, at most 64 kept. Written only after
  a successful run (see section 7).

## 6. Results and their interpretation

Per device: open ports with nmap's service name and product / version, the best OS
guess with its accuracy, the count of UDP ports in state `open|filtered` (no answer:
open or filtered, not decidable), and the changes since the last port scan of that
device (new open ports, closed ports).

Risky services are listed with a level and a recommendation in plain words:

| level | meaning | examples |
|---|---|---|
| high | fix soon: unencrypted logins, file sharing, remote desktops, open databases, UPnP | telnet, FTP, SMB, RDP, VNC, UPnP, SNMP, TFTP, MySQL, Redis |
| medium | check it: often needed, often weak | web admin page over http only, MQTT, RTSP camera stream, TR-069, NFS |
| info | good to know | SSH (fine with keys only and updates) |

A finding is a lead, not a verdict: a service may be needed, and the scan cannot see its
configuration (passwords, access lists, firmware age).

## 7. Data handling and privacy

- No MAC address and no Wi-Fi name is printed; product strings are masked for MACs.
  MACs are kept only in root-only files and in `router-devices.json` (below).
- Network id = HMAC-SHA256(key, router MAC + subnet); device id = HMAC-SHA256(key, MAC).
  Key: `/etc/harden-workstation/lan-scan.key` (root 0600, random); consent list:
  `/etc/harden-workstation/lan-scan.known` (root 0600, ids and dates only).
- `/var/lib/hardening/lan-scan/<id8>/` (root 0700): nmap's XML (contains MACs: local
  only, never uploaded), `devices.json`, `ports.json` (open ports per device id), the
  reports.
- "This time only": the XML files are removed after the report, no list is kept.
- `/var/lib/lan-scan/summary.json` (root:sectop 0640; root 0600 without a `sectop`
  group): the last port scan results per network and device, for sectop's ports box:
  address, role, maker, OS guess, open ports with service / product, risky services
  with the recommendation, new / closed ports since the scan before. No MAC: the network
  is recognized by a tag, SHA-256 of a fixed prefix and the router's MAC (sectop reads
  that MAC from the ARP table itself), plus the router's address and the subnet. Up to
  20 networks (oldest dropped), 64 devices each. Written only for remembered networks
  (answer 1); a scan of one device updates that device and keeps the others.
- `/var/lib/lan-scan/router-devices.json` (root:sectop 0640; root 0600 without a
  `sectop` group): the router tool's device records of its last successful run per
  network (replaced whole each run), with the counts, the network tag, the router's
  address, the subnet and the time. The only file of this tool outside root-only
  directories that holds MACs: sectop shows the MACs of the local devices in its devices
  box; nothing is uploaded. Up to 20 networks, 64 devices each.
- `/run/lan-scan/lan-scan.active` and `lan-scan.last` (0644, in a 0755 directory) hold
  the start and end times of a port scan only, so that sectop can tell the laptop's own
  scan from an attack (Suricata's scan signatures fire on it). Both directories are made
  0755 explicitly: the tool runs under umask 077 (a host check found the first version's
  `/run/hardening` at 0700, unreadable for sectop).
- `/run/lan-scan/tool/out.jsonl` (root 0600, directory root 0700): the router tool's
  output for the length of one run, removed after it is read (and by
  `lan-scan-restore.service`).

## 8. Limitations

- Wi-Fi with client isolation (hotspots, guest networks): only the router answers.
- A device that does not answer ARP is not seen (rare: ARP is needed to talk on a LAN).
- The maker comes from the MAC prefix: a randomized MAC has none.
- DNS (port 53) on a device may show as filtered: the Mullvad app blocks DNS outside the
  tunnel independently of the local network sharing setting.
- UDP results are slow and partly undecidable (`open|filtered`); OS detection needs at
  least one open and one closed TCP port.
- IPv4 only.

## References

- NIST SP 800-115, Technical Guide to Information Security Testing and Assessment (2008):
  section 4 (network discovery, port and service identification), section 6 and
  appendix B (planning, rules of engagement).
- Nmap Reference Guide: port scanning techniques, `--send-ip`, `--host-timeout`,
  service / version detection, OS detection (nmap.org/book/man.html).
- Mullvad: "Response to TunnelCrack vulnerability disclosure" (2023-08-09), local
  network sharing allows only private address ranges.
- nftables wiki: sets with timeouts; `socket cgroupv2` matching.
- systemd.exec(5), systemd.resource-control(5), systemd-run(1): `DynamicUser=`,
  capabilities, sandboxing, `IPAddressAllow=`, `--pipe`.
- MITRE CWE-250, Execution with Unnecessary Privileges.

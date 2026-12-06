#!/usr/bin/python3 -IB
"""tools/lan-scan.py - which devices are on the network this laptop is on, and which of
their ports and services are open.

  sudo tools/lan-scan.py                    find the devices (ARP), compare with the last scan
  sudo tools/lan-scan.py --ports [ADDR]     + quick port / service scan of every device (or one)
  sudo tools/lan-scan.py --thorough ADDR    + full port scan of one device (all tcp ports)
  sudo tools/lan-scan.py --router-tool      start the local router tool's unit in a short window
  sudo tools/lan-scan.py --restore          close a scan window left open (normally automatic)

Design 2026-11-24, docs/lan-scan.md.

Discovery: nmap's ARP ping (`nmap -sn -PR -n -e <uplink>`) on the uplink's subnet. ARP is
not IP: hostfw and Mullvad's kill switch (both nftables inet tables) are not in its way,
so nothing is opened for it.

nmap never runs as root (audit 2026-12-05: it parses answers of devices that may be
hostile): every nmap run is its own transient service lan-scan-nmap-<stamp>.service
(systemd-run --pipe --wait) with a throwaway user (DynamicUser), only CAP_NET_RAW +
CAP_NET_ADMIN, read-only system, no home, no devices, a syscall filter, IP only to the
scanned subnet (NMAP_PROPS). nmap's XML goes to its stdout = a root-only file this
script opened (the descriptor is handed over), so it needs no writable path. While it
runs, the script prints the user id and capabilities nmap has.

Port / service scan (--ports, --thorough): nmap's service sends IP packets through the
kernel (--send-ip), so every probe passes hostfw and Mullvad's rules. For the scan only:
- hostfw: sets lan_scan_cg (the service's cgroup) and lan_scan4 (the devices), with a
  timeout, rule out_lan_scan: only this service, only to these addresses. Inbound stays as it is
  (the uplink's firewalld zone must be drop or block: checked).
- Mullvad: local network sharing block -> allow for the scan, back to block after it.
  Three safety nets: try / finally (also on Ctrl-C, SIGTERM, SIGHUP), a systemd timer
  (lan-scan-safety, window + 2 min) and lan-scan-restore.service at boot, both acting
  on the marker file written before the change.
Quick: tcp top 1000 + udp top 50 (nmap-services), -sV --version-light, -O --osscan-limit,
-Pn -n -T4 --max-retries 2, --host-timeout 10m, window 15 min. Thorough (one device,
asked again): tcp 1-65535 + udp top 200, -sV, -O, --host-timeout 40m, window 45 min.
Report: open ports per device, services, OS guess, risky services in plain words (what
to tell the owner), new / closed since the last port scan of the device.

Only on my own network or one whose owner agrees: the first scan of a network asks
(1 = the owner agrees, remember it; 2 = this time only; 0 = stop). Refused when: not root,
hostfw not in enforce, Mullvad not connected, no IPv4 default route, the uplink is a
tunnel or a bridge, the subnet is not RFC 1918 or is larger than a /22, no ARP entry for
the router; port scans also when: the uplink's firewalld zone is not drop / block, the
hostfw ruleset has no scan sets (old ruleset loaded), lan-scan-restore.service is not
installed (sudo firewall/hostfw.sh install).

Privacy: no MAC address and no Wi-Fi name is printed. MACs are kept only in root-only
files and in the router tool's device records for sectop (router-devices.json, below).
Network id = HMAC-SHA256(key, router MAC + subnet); device id = HMAC-SHA256(key, MAC).
Key /etc/harden-workstation/lan-scan.key (root 0600, random, made at the first run),
consent list /etc/harden-workstation/lan-scan.known (root 0600, ids only).
nmap's XML (has the MACs) stays in /var/lib/hardening/lan-scan/<id8>/ (root 0700),
the device list and the open ports per device (ids, addresses, makers, dates) next to it.
"This time only" (2) keeps nothing: the XML is removed after the report, no lists.
/var/lib/lan-scan/summary.json (root:sectop 0640, no MAC): the last results per network
and device, for sectop's ports box (remembered networks only).
/run/lan-scan/lan-scan.active | .last (0644): start / end time of a port scan only, for
sectop (its own scan, not an attack). Exit: 0 done, 1 refused / stopped, 2 error.

Router tool (--router-tool, 2026-12-02): a local systemd unit (TOOL_UNIT, kept outside
this repository) runs in the same window as a port scan, for the router only, 2 minutes.
This script never sees the tool's login or secrets: it checks that the unit is a
hardened oneshot in its own slice (TOOL_SLICE: the hostfw window is that slice) that may
only reach the router, starts it, and reads its output from a root-only file (TOOL_OUT,
the unit's StandardOutput=truncate:). That output (JSON lines {"line": text}) is
untrusted: at most 40 short printable lines, MACs, long numbers and long tokens masked.
The tool's device records (2026-12-02): {"device": {"ip", "mac", "name", "link", "net"}}
per device connected now and one {"counts": {"active", "remembered"}}; every field is
checked (an address in this network, a MAC, a printable name of 32 characters at most,
a link and a network letter from small sets), bad records dropped, never printed (only
how many). Kept in /var/lib/lan-scan/router-devices.json (root:sectop 0640, per network,
the last run only), for sectop's devices box: the only file of this tool with MACs that
is not root-only (sectop shows the MACs of local devices; nothing is uploaded).
"""

import datetime
import grp
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import sys
import time
import xml.etree.ElementTree as ET

NMAP = "/usr/bin/nmap"
NFT = "/usr/sbin/nft"
MULLVAD = "/usr/bin/mullvad"
ROUTE = "/proc/net/route"
ARP = "/proc/net/arp"
ETC = "/etc/harden-workstation"
KEY = ETC + "/lan-scan.key"
KNOWN = ETC + "/lan-scan.known"
VAR = "/var/lib/hardening/lan-scan"
SYSTEMD_RUN = "/usr/bin/systemd-run"
SYSTEMCTL = "/usr/bin/systemctl"
FIREWALL_CMD = "/usr/bin/firewall-cmd"
NMAP_SERVICES = "/usr/share/nmap/nmap-services"
PYTHON = "/usr/bin/python3"
TOOL_UNIT = "lan-scan-router-tool.service"          # local unit, not in this repo
UNIT_DIR = "/etc/systemd/system/"                   # the only place for its unit file
TOOL_SLICE = "system-lanscantool.slice"             # the unit's Slice=, nothing else in it
TOOL_CG = "system.slice/" + TOOL_SLICE              # hostfw window element (level 2)
TOOL_WINDOW = 2                                     # min
TOOL_TIMEOUT = 120                                  # s (the unit's own limit is lower)
TOOL_MAX = 1 << 16                                  # bytes of the tool's output read
CGROOT = "/sys/fs/cgroup"
RUN_DIR = "/run/lan-scan"                          # 0755: start / end times, for sectop
TOOL_OUT_DIR = RUN_DIR + "/tool"                    # root 0700
TOOL_OUT = TOOL_OUT_DIR + "/out.jsonl"              # root 0600: the unit's StandardOutput
SHARE = "/var/lib/lan-scan/summary.json"            # 0640 root:sectop: last results, for sectop
ROUTER_SHARE = "/var/lib/lan-scan/router-devices.json"  # 0640 root:sectop: the tool's devices
TOOL_LINES = 40                                     # text lines of the tool shown
TOOL_DEVICES = 64                                   # device records kept
LINKS = ("2.4GHz", "5GHz", "6GHz", "wifi", "lan", "-")
NET_RE = re.compile(r"[A-Z]?")
SHARE_GROUP = "sectop"
SHARE_NETS = 20
SHARE_DEVICES = 64
SHARE_PORTS = 64
RESTORE_UNIT = "lan-scan-restore.service"           # firewall/lan-scan-restore.service
RESTORE_UNIT_FILE = "/etc/systemd/system/" + RESTORE_UNIT
SAFETY = "lan-scan-safety"                          # transient timer + service
SCAN_PREFIX = "lan-scan-nmap-"                      # system.slice/lan-scan-nmap-<stamp>.service
# nmap's transient service (module docstring). DynamicUser + only the two capabilities raw
# scans need (nmap --privileged). Started through python (bin_t: unconfined_service_t, as
# hostfw-noscope.service): no SELinux domain change at nmap's exec, which NoNewPrivileges
# would refuse. No MemoryDenyWriteExecute: nmap's PCRE2 may use its JIT (-sV).
NMAP_PROPS = (
    "DynamicUser=yes",
    "AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN",
    "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=yes",
    "PrivateTmp=yes",
    "PrivateDevices=yes",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "ProtectProc=invisible",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service",
    "SystemCallErrorNumber=EPERM",
    "RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_NETLINK AF_UNIX",
    "IPAddressDeny=any",
    "UMask=0077",
    "TasksMax=16",
)


CAP_NAMES = {12: "net_admin", 13: "net_raw"}
MARKER_NAME = "mullvad-lan.restore"                 # in VAR: the unit reads the same path
SAFE_ZONES = ("drop", "block")
# quick: every device; thorough: one device, asked again
PLANS = {
    "quick": {"tcp": 1000, "udp": 50, "version": ["--version-light"],
              "os": ["-O", "--osscan-limit"], "host_timeout": 10, "window": 15},
    "thorough": {"tcp": 0, "udp": 200, "version": [], "os": ["-O"],
                 "host_timeout": 40, "window": 45},
}
NOT_UPLINK = ("lo", "wg", "tun", "tap", "virbr", "vnet", "veth", "docker", "podman", "cni",
              "br-")
IFNAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
ANY_MAC = re.compile(r"(?i)\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b")
HEX64 = re.compile(r"[0-9a-f]{64}")
RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
MIN_PREFIX = 22
SCAN_TIMEOUT = 600
TEXT_RE = re.compile(r"[^\x20-\x7e]")


def say(*a):
    print(*a, flush=True)


def clean(s, n=40) -> str:
    """Text from a file or a tool, safe for a terminal: printable ASCII, cut."""
    return TEXT_RE.sub("?", str(s))[:n]


# --- the network ------------------------------------------------------------------------

def _ip4(h: str) -> ipaddress.IPv4Address:
    return ipaddress.IPv4Address(int(h, 16).to_bytes(4, sys.byteorder))


def uplink(route_text: str):
    """/proc/net/route -> (dev, router, subnet) of the default route with the lowest metric
    (tunnels and bridges never), or None. subnet: the connected route holding the router."""
    rows = []
    for line in route_text.splitlines()[1:]:
        f = line.split()
        if len(f) < 8 or not IFNAME_RE.fullmatch(f[0]):
            continue
        try:
            rows.append((f[0], _ip4(f[1]), _ip4(f[2]), int(f[3], 16), int(f[6]), _ip4(f[7])))
        except ValueError:
            continue
    best = None
    for dev, dst, gw, flags, metric, mask in rows:
        if int(dst) or int(mask) or flags & 3 != 3 or not int(gw):
            continue
        if not dev.startswith(NOT_UPLINK) and (best is None or metric < best[3]):
            best = (dev, gw, flags, metric)
    if best is None:
        return None
    subnet = None
    for dev, dst, _, flags, _, mask in rows:
        if dev != best[0] or flags & 2 or not flags & 1 or not int(mask):
            continue
        try:
            net = ipaddress.IPv4Network(f"{dst}/{mask}")
        except ValueError:
            continue
        if best[1] in net and (subnet is None or net.prefixlen > subnet.prefixlen):
            subnet = net
    return best[0], str(best[1]), subnet


def arp_mac(arp_text: str, ip: str, dev: str):
    for line in arp_text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 6 and f[0] == ip and f[5] == dev and int(f[2], 16) & 2:
            mac = f[3].lower()
            if MAC_RE.fullmatch(mac) and mac != "00:00:00:00:00:00":
                return mac
    return None


def refuse(up, hostfw_enforce: bool, vpn_connected: bool, gw_mac) -> str:
    """Why this network must not be scanned now, '' = fine."""
    if not hostfw_enforce:
        return "hostfw is not in enforce mode (sudo hostfw enforce)"
    if not vpn_connected:
        return "Mullvad is not connected (mullvad status)"
    if up is None:
        return "no IPv4 default route (not connected?)"
    dev, _, subnet = up
    if dev.startswith(NOT_UPLINK):
        return f"uplink {dev} is a tunnel or a bridge"
    if subnet is None:
        return "no connected route holds the router's address"
    if not any(subnet.subnet_of(n) for n in RFC1918):
        return f"{subnet} is not a private (RFC 1918) network"
    if subnet.prefixlen < MIN_PREFIX:
        return f"{subnet} is larger than a /{MIN_PREFIX}"
    if gw_mac is None:
        return "no ARP entry for the router yet (try again in a minute)"
    return ""


def net_id(key: bytes, gw_mac: str, subnet) -> str:
    return hmac.new(key, b"lanscan1\0" + gw_mac.encode() + b"\0" + str(subnet).encode(),
                    hashlib.sha256).hexdigest()


def dev_id(key: bytes, mac: str) -> str:
    return hmac.new(key, b"dev1\0" + mac.lower().encode(), hashlib.sha256).hexdigest()


def random_mac(mac: str) -> bool:
    """Locally administered (bit 1 of the first octet): a randomized / made-up MAC."""
    return bool(int(mac[:2], 16) & 0x02)


# --- root files ---------------------------------------------------------------------------

def write_root(path: str, text: str, mode: int = 0o600) -> None:
    d, name = os.path.split(path)
    tmp = os.path.join(d, f".{name}.tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(text.encode("utf-8"))
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def read_text(path: str, limit: int = 1 << 20, bad_bits: int = 0o077):
    """A root-only file of mine: regular, not a link, -> text, None when missing.
    bad_bits 0o037: group read allowed (the summary for sectop)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & bad_bits:
            raise ValueError(f"{path}: not my own regular file (mode {st.st_mode & 0o777:o})")
        return f.read(limit).decode("utf-8", "replace")


def load_key(path: str = KEY) -> bytes:
    text = read_text(path)
    if text is None:
        key = os.urandom(32)
        write_root(path, key.hex() + "\n")
        say(f"key: {path} made (root 0600, random)")
        return key
    if not HEX64.fullmatch(text.strip()):
        raise ValueError(f"{path}: not 64 hex digits")
    return bytes.fromhex(text.strip())


def parse_known(text) -> dict:
    out = {}
    for line in (text or "").splitlines():
        f = line.split("#", 1)[0].split()
        if len(f) >= 2 and HEX64.fullmatch(f[0]):
            out[f[0]] = f[1]
    return out


def render_known(known: dict) -> str:
    lines = ["# lan-scan: networks whose owner agreed to a scan (tools/lan-scan.py).",
             "# <network id> <date>: HMAC-SHA256 of router MAC + subnet, no name, no MAC."]
    lines += [f"{n} {d}" for n, d in sorted(known.items(), key=lambda kv: kv[1])]
    return "\n".join(lines) + "\n"


def ask(tty: str = "/dev/tty", out=say, choices=("1", "2", "0")) -> str:
    """One of `choices` from the terminal, asked again up to 3 times; the last choice is
    the safe answer (stop) on no answer. The question ends with a newline (a line filter
    in front of the screen shows whole lines only)."""
    stop = choices[-1]
    words = ", ".join(choices[:-1]) + " or " + stop
    for _ in range(3):
        out(f"type {words}, then Enter:")
        try:
            with open(tty) as t:
                a = t.readline()
        except OSError:
            return stop
        if not a:
            return stop
        a = a.strip()
        if a in choices:
            return a
        out(f"'{clean(a, 10)}' is not {words}")
    return stop


# --- nmap ---------------------------------------------------------------------------------

def discover_argv(dev: str, subnet) -> list:
    """ARP ping; XML to stdout (-oX -: nmap's screen output, which has MACs, is off)."""
    return [NMAP, "--privileged", "-sn", "-PR", "-n", "-e", dev, "--max-retries", "2",
            "-oX", "-", str(subnet)]


def go_wrapper(nmap: str) -> str:
    """Python run inside the service: wait for "go" (a port scan: the hostfw window is
    open), then become nmap (only that path). stdin is the pipe from this script:
    /dev/null for nmap."""
    return ("import os, sys\n"
            f"if sys.argv[1:2] != [{nmap!r}] or sys.stdin.readline().strip() != 'go':\n"
            "    sys.exit(3)\n"
            "os.dup2(os.open(os.devnull, os.O_RDONLY), 0)\n"
            "os.execv(sys.argv[1], sys.argv[1:])\n")


def service_argv(unit: str, subnet, timeout: int, inner: list) -> list:
    """nmap (inner) as the transient service <unit> (NMAP_PROPS), IP only to subnet; the
    service gets this script's stdin / stdout / stderr (--pipe) and it waits for it."""
    props = list(NMAP_PROPS) + [f"IPAddressAllow={subnet}",
                                f"RuntimeMaxSec={int(timeout) + 60}"]
    return ([SYSTEMD_RUN, "--quiet", "--pipe", "--wait", "--collect", f"--unit={unit}",
             "--slice=system.slice", "--service-type=exec",
             "--description=lan-scan: nmap, throwaway user, network capabilities only"]
            + [f"--property={p}" for p in props]
            + ["--", PYTHON, "-I", "-B", "-c", go_wrapper(NMAP)] + list(inner))


def caps_text(hex_mask: str) -> str:
    """CapEff of /proc/<pid>/status -> 'net_admin net_raw' (other bits by number)."""
    try:
        v = int(hex_mask, 16)
    except ValueError:
        return "?"
    names = [CAP_NAMES.get(b, f"cap{b}") for b in range(64) if v >> b & 1]
    return " ".join(names) or "none"


def nmap_identity(unit: str) -> str:
    """Who nmap runs as: 'uid 61234, capabilities net_admin net_raw', '' if not readable."""
    rc, out = _cmd([SYSTEMCTL, "show", "-p", "MainPID", "--value", unit])
    pid = out.strip()
    if rc != 0 or not pid.isdigit() or pid == "0":
        return ""
    try:
        with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as f:
            st = dict(ln.split(":", 1) for ln in f.read().splitlines() if ":" in ln)
        uid = st["Uid"].split()[1]                       # effective
        return f"uid {uid}, capabilities {caps_text(st['CapEff'].strip())}"
    except (OSError, KeyError, IndexError, ValueError):
        return ""


def work_dir() -> str:
    """Root 0700 dir in /run for the files handed to nmap's service: never /tmp. systemd
    (init_t) may not use a file root made in /tmp from the admin's sudo (user_tmp_t): the
    kernel drops the descriptor from the D-Bus message, systemd then drops off the bus
    ("Got disconnect on API bus", host 2026-12-06, admin 117 / 118: AVC init_t write
    user_tmp_t). /run (var_run_t) and /var/lib (var_lib_t) work."""
    own_dir(RUN_DIR)
    d = os.path.join(RUN_DIR, "work")
    private_dir(d)
    return d


def run_service(argv: list, unit: str, subnet, xml_path: str, timeout: int,
                every: int = 15, opened=None) -> int:
    """nmap (argv) in its service <unit>: start, wait for the cgroup, opened(cg_rel) (the
    hostfw window of a port scan; False = stop), say go, wait (a line every `every` s,
    killed after `timeout` s). XML -> xml_path (root 0600). nmap's stderr: 5 lines,
    MACs masked."""
    cg_rel = f"system.slice/{unit}.service"
    # not a pipe: a chatty nmap cannot block on it; not in /tmp: work_dir()
    err_f = tempfile.TemporaryFile(dir=work_dir())
    fd = os.open(xml_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        p = subprocess.Popen(service_argv(unit, subnet, timeout, argv),
                             stdin=subprocess.PIPE, stdout=fd, stderr=err_f,
                             env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"})
    finally:
        os.close(fd)
    t0 = time.monotonic()
    while not os.path.isdir(os.path.join(CGROOT, cg_rel)):
        if p.poll() is not None or time.monotonic() - t0 > 15:
            p.kill()
            p.wait()
            say(f"  service {unit}.service did not start")
            _say_err(err_f)
            return 2
        time.sleep(0.1)
    if opened is not None and not opened(cg_rel):
        p.kill()
        p.wait()
        _cmd([SYSTEMCTL, "stop", f"{unit}.service"])
        return 2
    try:
        p.stdin.write(b"go\n")
        p.stdin.close()
    except OSError:
        pass
    time.sleep(0.3)
    who = nmap_identity(f"{unit}.service")
    if who:
        say(f"  nmap runs as {who}")
    nxt = every
    while p.poll() is None:
        time.sleep(0.5)
        el = time.monotonic() - t0
        if el >= nxt:
            say(f"  ... nmap running {int(el // 60)} min {int(el % 60)} s")
            nxt += every
        if el > timeout:
            p.kill()
            _cmd([SYSTEMCTL, "stop", f"{unit}.service"])
            say(f"  nmap killed after {timeout} s")
    _say_err(err_f)
    return p.returncode


def _say_err(err_f) -> None:
    err_f.seek(0)
    err = err_f.read(1 << 16).decode("utf-8", "replace")
    err_f.close()
    for line in err.splitlines()[:5]:
        say("  nmap: " + mask_line(clean(ANY_MAC.sub("<mac>", line), 160)))


def run_nmap(argv: list, unit: str, subnet, xml_path: str,
             timeout: int = SCAN_TIMEOUT) -> int:
    """Discovery: nmap's service, no window (ARP is not IP)."""
    say("  " + " ".join(argv[:-3]) + " -oX <root-only file> " + argv[-1])
    return run_service(argv, unit, subnet, xml_path, timeout, every=10)


def parse_xml(text: str) -> list:
    """nmap -oX -> [{"ip", "mac" or None, "vendor"}] of the hosts that are up."""
    root = ET.fromstring(text)
    out = []
    for h in root.iter("host"):
        st = h.find("status")
        if st is None or st.get("state") != "up":
            continue
        ip = mac = None
        vendor = ""
        for a in h.findall("address"):
            t = a.get("addrtype")
            if t == "ipv4":
                try:
                    ip = str(ipaddress.IPv4Address(a.get("addr", "")))
                except ValueError:
                    ip = None
            elif t == "mac":
                m = (a.get("addr") or "").lower()
                if MAC_RE.fullmatch(m):
                    mac, vendor = m, clean(a.get("vendor") or "", 40)
        if ip:
            out.append({"ip": ip, "mac": mac, "vendor": vendor})
    return sorted(out, key=lambda d: ipaddress.IPv4Address(d["ip"]))


def report(hosts: list, key: bytes, gw: str, last: dict, today: str):
    """-> (lines to print, the new device list). last / new: {device id: {first, last, ip,
    maker, up}}; this laptop (no MAC in nmap's list) is shown, never kept. A device seen
    once stays in the list (back later = known, not new); "gone" = up at the last scan,
    not now."""
    lines, seen = [], {}
    for h in hosts:
        if h["mac"] is None:
            lines.append(f"  {h['ip']:<16} this laptop")
            continue
        did = dev_id(key, h["mac"])
        maker = "random MAC" if random_mac(h["mac"]) else (h["vendor"] or "unknown maker")
        old = last.get(did) if isinstance(last.get(did), dict) else None
        seen[did] = {"first": old.get("first", today) if old else today, "last": today,
                     "ip": h["ip"], "maker": maker, "up": True}
        role = "router" if h["ip"] == gw else ""
        state = f"known since {clean(old.get('first', '?'), 10)}" if old else \
            ("NEW" if last else "first scan")
        lines.append(f"  {h['ip']:<16} {role:<7} {maker:<28} {state}")
    keep = dict(seen)
    for d, old in last.items():
        if d in seen or not isinstance(old, dict):
            continue
        if old.get("up", True):
            lines.append(f"  {clean(old.get('ip', '?'), 16):<16} gone    "
                         f"{clean(old.get('maker', '?'), 28):<28} "
                         f"last seen {clean(old.get('last', '?'), 10)}")
        keep[d] = {**old, "up": False}
    return lines, keep


# --- port / service scan: what is open -----------------------------------------------------

# risky services, in plain words for the owner: (proto, port) or service name ->
# (level, what it is, what to do). high = fix soon, medium = check it, info = good to know.
RISK_PORT = {
    ("tcp", 23): ("high", "telnet: remote login, the password crosses the network unencrypted",
                  "turn telnet off on the device; use SSH or the device's https page"),
    ("tcp", 21): ("high", "FTP: file transfer, passwords and files unencrypted",
                  "turn FTP off, or use SFTP / FTPS"),
    ("tcp", 445): ("high", "SMB file sharing open to the whole network",
                   "turn sharing off if not used; no guest access; SMBv1 off; strong password"),
    ("tcp", 139): ("high", "NetBIOS / old Windows file sharing",
                   "turn it off if not used (it is only needed by very old devices)"),
    ("tcp", 3389): ("high", "RDP: Windows remote desktop",
                    "turn it off if not used; else Network Level Authentication, a strong "
                    "password, updates"),
    ("tcp", 5900): ("high", "VNC: remote desktop, often weak or no password",
                    "turn it off if not used; else a strong password, only on this network"),
    ("udp", 1900): ("high", "UPnP: lets any device on the network open ports on the router "
                    "to the internet",
                    "turn UPnP off in the router's settings (unless a game console needs it)"),
    ("udp", 161): ("high", "SNMP: device information, the default password is often 'public'",
                   "turn SNMP off, or change the community name"),
    ("udp", 69): ("high", "TFTP: file transfer without any password",
                  "turn it off"),
    ("tcp", 1883): ("medium", "MQTT (smart home / IoT) without encryption",
                    "use a password and TLS (port 8883), or keep it off"),
    ("tcp", 554): ("medium", "RTSP: a camera's live video stream",
                   "set a strong password on the camera; update its firmware"),
    ("tcp", 7547): ("medium", "TR-069: the internet provider's remote management of the router",
                    "normal for provider routers; keep the router's firmware updated"),
    ("tcp", 2049): ("medium", "NFS file sharing", "turn it off if not used"),
    ("tcp", 111): ("medium", "rpcbind (used by NFS)", "turn it off if NFS is not used"),
    ("tcp", 3306): ("high", "MySQL / MariaDB database open to the network",
                    "allow only local connections (bind to 127.0.0.1)"),
    ("tcp", 5432): ("high", "PostgreSQL database open to the network",
                    "allow only local connections (listen_addresses = localhost)"),
    ("tcp", 6379): ("high", "Redis database, often without a password",
                    "bind it to 127.0.0.1 and set a password"),
    ("tcp", 27017): ("high", "MongoDB database, often without a password",
                     "bind it to 127.0.0.1 and turn authentication on"),
    ("tcp", 9200): ("high", "Elasticsearch, often without a password",
                    "bind it to 127.0.0.1 and turn security on"),
    ("tcp", 22): ("info", "SSH: remote login (encrypted)",
                  "fine when used: password login off (keys only), kept updated"),
}
RISK_NAME = {   # the same services on other ports (nmap's service name)
    "telnet": ("tcp", 23), "ftp": ("tcp", 21), "microsoft-ds": ("tcp", 445),
    "netbios-ssn": ("tcp", 139), "ms-wbt-server": ("tcp", 3389), "vnc": ("tcp", 5900),
    "upnp": ("udp", 1900), "snmp": ("udp", 161), "tftp": ("udp", 69), "mqtt": ("tcp", 1883),
    "rtsp": ("tcp", 554), "mysql": ("tcp", 3306), "postgresql": ("tcp", 5432),
    "redis": ("tcp", 6379), "mongodb": ("tcp", 27017), "ssh": ("tcp", 22),
}
HTTP_ONLY = ("medium", "a web page (admin page?) only over http: the password crosses the "
             "network unencrypted",
             "use the device's https page if it has one; change the default password; keep "
             "the firmware updated")
LEVEL_RANK = {"high": 0, "medium": 1, "info": 2}


def marker_path() -> str:
    return os.path.join(VAR, MARKER_NAME)


def top_ports(services_text: str, proto: str, n: int) -> list:
    """nmap-services -> the n most common ports of proto (tcp / udp), sorted by number."""
    rows = []
    for line in services_text.splitlines():
        f = line.split()
        if len(f) < 3 or line.startswith("#") or "/" not in f[1]:
            continue
        port, _, pr = f[1].partition("/")
        if pr != proto:
            continue
        try:
            rows.append((float(f[2]), int(port)))
        except ValueError:
            continue
    rows.sort(key=lambda r: (-r[0], r[1]))
    return sorted({p for _, p in rows[:n]})


def port_spec(services_text: str, plan: dict) -> str:
    """-p value: T:<ports>,U:<ports> (thorough: T:1-65535)."""
    tcp = "1-65535" if not plan["tcp"] else \
        ",".join(map(str, top_ports(services_text, "tcp", plan["tcp"])))
    udp = ",".join(map(str, top_ports(services_text, "udp", plan["udp"])))
    if not tcp or not udp:
        raise ValueError("nmap-services: no port list")
    return f"T:{tcp},U:{udp}"


def ports_argv(dev: str, spec: str, plan: dict, targets: list) -> list:
    return ([NMAP, "--privileged", "-sS", "-sU", "-p", spec, "-sV"] + plan["version"]
            + plan["os"]
            + ["-Pn", "-n", "-T4", "--max-retries", "2",
               "--host-timeout", f"{plan['host_timeout']}m", "--send-ip", "-e", dev,
               "-oX", "-"] + list(targets))


TOKEN = re.compile(r"[A-Za-z0-9+/=_-]+")
FP16 = re.compile(r"[0-9a-f]{16}")


def _mask_token(m) -> str:
    w = m.group()
    if FP16.fullmatch(w):
        return w                                  # first 16 hex of a certificate's sha256
    digits = sum(c.isdigit() for c in w)
    if len(w) >= 20 and digits:
        return "<long>"
    return "<n>" if digits >= 7 else w


def mask_line(text: str) -> str:
    """MACs, words with 7+ digits and words of 20+ characters with a digit are masked: a
    serial number, an IMEI, a session id or a token never reaches the screen or a file."""
    return TOKEN.sub(_mask_token, ANY_MAC.sub("<mac>", text))


def _record(raw: str):
    """One output line -> (kind, value) for {"line": str}, {"device": dict}, {"counts":
    dict}; None for anything else (pure)."""
    try:
        r = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(r, dict) or len(r) != 1:
        return None
    kind, v = next(iter(r.items()))
    if (kind, type(v)) in (("line", str), ("device", dict), ("counts", dict)):
        return kind, v
    return None


def tool_lines(text: str) -> list:
    """The tool's JSON lines {"line": text} -> report lines (pure). The tool runs as
    nobody and reads the router's answers: its output is not trusted. Anything else than
    that one key is dropped (device records: tool_devices); at most 40 lines, printable,
    160 characters, masked."""
    out = []
    for raw in text.splitlines():
        r = _record(raw)
        if r is None or r[0] != "line":
            continue
        out.append("  " + mask_line(clean(r[1], 160)))
        if len(out) >= TOOL_LINES:
            break
    return out


def check_device(v: dict, subnet) -> dict:
    """One device record -> clean record, or None (pure). Exactly the five keys: an IPv4
    address in the subnet, a MAC (lower case, colons), a printable name (any script, no
    control or format character) of 32 characters at most, a link from LINKS, a network
    letter A-Z or ""."""
    if set(v) != {"ip", "mac", "name", "link", "net"} or not all(
            isinstance(x, str) for x in v.values()):
        return None
    try:
        ip = ipaddress.IPv4Address(v["ip"])
    except ValueError:
        return None
    if subnet is None or ip not in ipaddress.IPv4Network(str(subnet)):
        return None
    mac = v["mac"].lower().replace("-", ":")
    name = v["name"].strip()
    if not MAC_RE.fullmatch(mac) or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
        return None
    if len(name) > 32 or not name.isprintable():
        return None
    if v["link"] not in LINKS or not NET_RE.fullmatch(v["net"]):
        return None
    return {"ip": str(ip), "mac": mac, "name": name, "link": v["link"], "net": v["net"]}


def tool_devices(text: str, subnet) -> tuple:
    """The tool's device records -> (devices, counts or None, dropped) (pure). A MAC seen
    twice: the first kept. At most TOOL_DEVICES. Never printed: only the numbers."""
    devs, macs, counts, dropped = [], set(), None, 0
    for raw in text.splitlines():
        r = _record(raw)
        if r is None or r[0] == "line":
            continue
        kind, v = r
        if kind == "counts":
            ok = (set(v) == {"active", "remembered"} and all(
                type(x) is int and 0 <= x <= 100000 for x in v.values()))
            if ok and counts is None:
                counts = {"active": v["active"], "remembered": v["remembered"]}
            else:
                dropped += 1
            continue
        d = check_device(v, subnet)
        if d is None or d["mac"] in macs or len(devs) >= TOOL_DEVICES:
            dropped += 1
            continue
        macs.add(d["mac"])
        devs.append(d)
    return devs, counts, dropped


def other_lines(text: str, n: int = 5) -> tuple:
    """The tool's lines that are not {"line": text} or a record (its errors: stderr goes
    to the same file) -> (count, the first n cleaned and masked)."""
    bad = []
    for raw in text.splitlines():
        if _record(raw) is not None:
            continue
        if raw.strip():
            bad.append(raw)
    return len(bad), ["  tool: " + mask_line(clean(x, 160)) for x in bad[:n]]


UNIT_PROPS = ("LoadState", "FragmentPath", "DropInPaths", "Slice", "Type", "User",
              "DynamicUser", "NoNewPrivileges", "CapabilityBoundingSet", "AmbientCapabilities",
              "ProtectSystem", "IPAddressDeny", "IPAddressAllow")


def parse_show(text: str) -> dict:
    """systemctl show -p A -p B ... -> {A: value}."""
    out = {}
    for line in text.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            out[k] = v.strip()
    return out


def _nets(value: str):
    """'192.0.2.1/32 ::/0' -> {networks} or None when a word is no network."""
    try:
        return {ipaddress.ip_network(w, strict=False) for w in value.split()}
    except ValueError:
        return None


def unit_problem(p: dict, gw: str) -> str:
    """Why the local unit must not run, '' = fine. The tool's login and secrets are the
    unit's business; these are the limits this script relies on: a oneshot in its own
    slice (the hostfw window), not root, no capabilities, no new privileges, a read-only
    system, and IP traffic to the router only (systemd's own filter, on top of hostfw)."""
    if p.get("LoadState") != "loaded":
        return f"{TOOL_UNIT} is not installed (LoadState {clean(p.get('LoadState', '?'), 20)})"
    frag = p.get("FragmentPath", "")
    if not frag.startswith(UNIT_DIR) or "/../" in frag:
        return f"{TOOL_UNIT}: unit file not in {UNIT_DIR} ({clean(frag, 80)})"
    for d in p.get("DropInPaths", "").split():
        if not d.startswith("/usr/lib/systemd/"):
            return f"{TOOL_UNIT}: drop-in {clean(d, 80)} (only the system's own are allowed)"
    if p.get("Slice") != TOOL_SLICE:
        return f"{TOOL_UNIT}: Slice is {clean(p.get('Slice', '?'), 40)}, not {TOOL_SLICE}"
    if p.get("Type") != "oneshot":
        return f"{TOOL_UNIT}: Type is {clean(p.get('Type', '?'), 20)}, not oneshot"
    user = p.get("User", "")
    if user in ("root", "0") or (not user and p.get("DynamicUser") != "yes"):
        return f"{TOOL_UNIT}: runs as root (User= missing or root)"
    if p.get("NoNewPrivileges") != "yes":
        return f"{TOOL_UNIT}: NoNewPrivileges is not yes"
    for k in ("CapabilityBoundingSet", "AmbientCapabilities"):
        if p.get(k, "?"):
            return f"{TOOL_UNIT}: {k} is not empty (no capabilities allowed)"
    if p.get("ProtectSystem") != "strict":
        return f"{TOOL_UNIT}: ProtectSystem is not strict"
    deny = _nets(p.get("IPAddressDeny", ""))
    if not deny or ipaddress.ip_network("0.0.0.0/0") not in deny:
        return f"{TOOL_UNIT}: IPAddressDeny is not any"
    allow = _nets(p.get("IPAddressAllow", ""))
    if allow != {ipaddress.ip_network(f"{gw}/32")}:
        return f"{TOOL_UNIT}: IPAddressAllow must be the router {gw} only"
    return ""


def unit_file_problem(path: str, root_uid: int = 0) -> str:
    """The unit file: a regular file (not a link), root's, not writable by others."""
    try:
        st = os.lstat(path)
    except OSError as e:
        return f"{path}: {e.strerror}"
    if not stat.S_ISREG(st.st_mode):
        return f"{path}: not a regular file (a link?)"
    if st.st_uid != root_uid or st.st_mode & 0o022:
        return f"{path}: not owned by root, or writable by group / others"
    return ""


def unit_props() -> dict:
    argv = [SYSTEMCTL, "show", TOOL_UNIT]
    for k in UNIT_PROPS:
        argv += ["-p", k]
    rc, out = _cmd(argv)
    return parse_show(out) if rc == 0 else {}


def private_dir(d: str) -> None:
    """A root-only directory of this tool (0700)."""
    os.makedirs(d, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise OSError(f"{d}: not a root-owned directory")
    os.chmod(d, 0o700)


def drop_output(path: str = None) -> None:
    try:
        os.unlink(path or TOOL_OUT)
    except FileNotFoundError:
        pass


def window_rules(cg_path: str, hosts: list, minutes: int) -> str:
    t = f"timeout {int(minutes)}m"
    return (f'add element inet hostfw lan_scan_cg {{ "{cg_path}" {t} }}\n'
            f"add element inet hostfw lan_scan4 {{ " + ", ".join(f"{h} {t}" for h in hosts)
            + " }\n")


def nft_stdin(text: str) -> int:
    try:
        return subprocess.run([NFT, "-f", "-"], input=text, text=True, capture_output=True,
                              timeout=15, env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"}
                              ).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 127


def mullvad_lan():
    """Mullvad's local network sharing: 'allow' / 'block' / None (not readable)."""
    rc, out = _cmd([MULLVAD, "lan", "get"])
    m = re.search(r"setting:\s*(allow|block)\b", out) if rc == 0 else None
    return m.group(1) if m else None


def uplink_zone(dev: str):
    """The firewalld zone of the uplink (its own, else the default zone), None unknown."""
    rc, out = _cmd([FIREWALL_CMD, f"--get-zone-of-interface={dev}"])
    zone = out.strip() if rc == 0 else ""
    if not zone:
        rc, out = _cmd([FIREWALL_CMD, "--get-default-zone"])
        zone = out.strip() if rc == 0 else ""
    return clean(zone, 30) or None


def scan_sets_loaded() -> bool:
    return all(_cmd([NFT, "list", "set", "inet", "hostfw", n])[0] == 0
               for n in ("lan_scan4", "lan_scan_cg"))


def restore_unit_ok() -> bool:
    """Installed, enabled, and the version that stops nmap's services (not the old
    scopes): an older file -> sudo firewall/hostfw.sh install."""
    rc, out = _cmd([SYSTEMCTL, "is-enabled", RESTORE_UNIT])
    try:
        with open(RESTORE_UNIT_FILE, encoding="utf-8", errors="replace") as f:
            current = f'"{SCAN_PREFIX}*.service"' in f.read(1 << 16)
    except OSError:
        return False
    return current and out.strip() == "enabled"


def refuse_ports(zone, sets_loaded: bool, unit_ok: bool, lan_state) -> str:
    """Why no port scan now (on top of refuse()), '' = fine."""
    if zone not in SAFE_ZONES:
        return (f"the uplink's firewalld zone is {zone or 'unknown'}, not drop / block: "
                "new connections from the LAN to this laptop would not be dropped")
    if not sets_loaded:
        return "hostfw has no scan sets: old ruleset (sudo systemctl reload hostfw.service)"
    if not unit_ok:
        return (f"{RESTORE_UNIT} is not installed / enabled or is an older version "
                "(sudo firewall/hostfw.sh install)")
    if lan_state is None:
        return "Mullvad's local network sharing setting is not readable (mullvad lan get)"
    return ""


def own_dir(d: str) -> None:
    """A directory of this tool that others may enter: root, 0755 (makedirs alone gives
    0700 under this tool's umask 077: admin 84 found /run/hardening so)."""
    os.makedirs(d, mode=0o755, exist_ok=True)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0:
        raise OSError(f"{d}: not a root-owned directory")
    os.chmod(d, 0o755)


def write_public(path: str, text: str) -> None:
    """/run/lan-scan/*: 0644, for sectop (times only)."""
    own_dir(os.path.dirname(path))
    write_root(path, text, 0o644)


def router_tag(mac: str) -> str:
    """Tells sectop which network a summary is for (sectop reads the router's MAC from the
    ARP table itself); the file is root:sectop 0640, never uploaded."""
    return hashlib.sha256(b"lan-scan-router1:" + mac.lower().encode()).hexdigest()[:16]


def summary_entry(scanned: dict, macs: dict, makers: dict, key: bytes, gw: str,
                  last: dict, now: int, kind: str) -> list:
    """-> devices for sectop's ports box: address, role, maker, OS, open ports, risks,
    new / closed since the last port scan. No MAC (MACs are only used for the diff)."""
    out = []
    for ip in sorted(scanned, key=ipaddress.IPv4Address)[:SHARE_DEVICES]:
        rec = scanned[ip]
        now_open = sorted(f"{o['proto']}/{o['port']}" for o in rec["open"])
        mac = macs.get(ip)
        old = last.get(dev_id(key, mac)) if mac else None
        old_open = old.get("open") if isinstance(old, dict) else None
        out.append({
            "ip": ip, "role": "router" if ip == gw else "",
            "maker": clean(makers.get(ip, ""), 40), "os": rec["os"], "when": now,
            "kind": kind, "maybe": rec["maybe"],
            "open": [[o["proto"], o["port"], o["service"], o["product"]]
                     for o in rec["open"][:SHARE_PORTS]],
            "risks": [list(r) for r in risks(rec)],
            "new": [x for x in now_open if x not in old_open] if old_open is not None else None,
            "closed": [x for x in old_open if x not in now_open][:SHARE_PORTS]
            if old_open is not None else None})
    return out


def _write_shared(path: str, doc: dict, group: str) -> str:
    """A file for sectop: root:group 0640 (no such group: root 0600). -> the mode as text."""
    try:
        gid = grp.getgrnam(group).gr_gid
    except KeyError:
        gid = None
    mode = 0o640 if gid is not None else 0o600
    write_root(path, json.dumps(doc, indent=1, sort_keys=True) + "\n", mode)
    if gid is not None:
        os.chown(path, 0, gid)
    return f"{mode:o} root:{group if gid is not None else 'root'}"


def _old_nets(path: str) -> dict:
    try:
        old = json.loads(read_text(path, bad_bits=0o037) or "{}")
    except (ValueError, OSError):
        old = {}
    nets = old.get("networks") if isinstance(old, dict) else None
    return nets if isinstance(nets, dict) else {}


def _keep_newest(nets: dict) -> None:
    if len(nets) > SHARE_NETS:
        for k in sorted(nets, key=lambda k: nets[k].get("when", 0))[:len(nets) - SHARE_NETS]:
            del nets[k]


def share_router(nid8: str, tag: str, subnet, gw: str, devices: list, counts, now: int,
                 path: str = None, group: str = None) -> str:
    """This network's entry of /var/lib/lan-scan/router-devices.json: the router tool's
    last device records (replaced whole, a snapshot). -> the file's mode as text."""
    path = path or ROUTER_SHARE
    own_dir(os.path.dirname(path))
    nets = _old_nets(path)
    nets[nid8] = {"router_tag": tag, "subnet": str(subnet), "gw": gw, "when": now,
                  "active": counts["active"] if counts else None,
                  "remembered": counts["remembered"] if counts else None,
                  "devices": sorted(devices, key=lambda d: ipaddress.IPv4Address(d["ip"]))}
    _keep_newest(nets)
    return _write_shared(path, {"v": 1, "networks": nets}, group or SHARE_GROUP)


def share_summary(nid8: str, tag: str, subnet, gw: str, devices: list, now: int,
                  path: str = None, group: str = None) -> str:
    """Merge this scan into /var/lib/lan-scan/summary.json (per network, per device: a
    scan of one device keeps the others). -> the file's mode as text."""
    path = path or SHARE
    group = group or SHARE_GROUP
    own_dir(os.path.dirname(path))
    nets = _old_nets(path)
    net = nets.get(nid8) if isinstance(nets.get(nid8), dict) else {}
    devs = {d["ip"]: d for d in net.get("devices", []) if isinstance(d, dict) and "ip" in d}
    for d in devices:
        devs[d["ip"]] = d
    nets[nid8] = {"router_tag": tag, "subnet": str(subnet), "gw": gw, "when": now,
                  "devices": [devs[k] for k in sorted(devs, key=ipaddress.IPv4Address)]
                  [:SHARE_DEVICES]}
    _keep_newest(nets)
    return _write_shared(path, {"v": 1, "networks": nets}, group)


def safety_start(minutes: int) -> int:
    for u in (SAFETY + ".timer", SAFETY + ".service"):
        _cmd([SYSTEMCTL, "stop", u])
        _cmd([SYSTEMCTL, "reset-failed", u])
    rc, _ = _cmd([SYSTEMD_RUN, "--quiet", f"--unit={SAFETY}", f"--on-active={int(minutes)}m",
                  "--timer-property=AccuracySec=5s",
                  "--description=lan-scan safety net: close the scan window",
                  SYSTEMCTL, "start", RESTORE_UNIT])
    return rc


def close_window(unit=None) -> list:
    """Back to normal: the scan's nmap service (or the tool's slice) stopped, both scan
    sets empty, Mullvad's local network sharing back to block when the marker says this
    tool changed it, the safety timer stopped. -> problems (empty = all fine). No unit
    given (--restore, a window left open): every nmap service of this tool and the tool's
    slice stopped, a tool output left behind removed."""
    bad = []
    if unit:
        _cmd([SYSTEMCTL, "stop", unit])
    else:
        _cmd([SYSTEMCTL, "stop", SCAN_PREFIX + "*.service"])
        _cmd([SYSTEMCTL, "stop", TOOL_SLICE])
        drop_output()
    for n in ("lan_scan4", "lan_scan_cg"):
        rc, _ = _cmd([NFT, "flush", "set", "inet", "hostfw", n])
        if rc != 0 and hostfw_loaded():
            bad.append(f"nft flush set {n} failed")
    if os.path.exists(marker_path()):
        for i in range(5):
            _cmd([MULLVAD, "lan", "set", "block"])
            if mullvad_lan() == "block":
                os.unlink(marker_path())
                say("Mullvad: local network sharing back to block")
                break
            time.sleep(1 + i)
        else:
            bad.append("Mullvad's local network sharing is NOT back to block: "
                       "mullvad lan set block (the boot check retries)")
    _cmd([SYSTEMCTL, "stop", SAFETY + ".timer"])
    return bad


def hostfw_loaded() -> bool:
    return _cmd([NFT, "list", "table", "inet", "hostfw"])[0] == 0


def run_scoped(argv: list, unit: str, subnet, hosts: list, xml_path: str, window: int,
               timeout: int) -> int:
    """Port scan: nmap's service <unit>; once its cgroup is there the hostfw window opens
    for it (only this service, only to hosts), then go."""
    say("  " + " ".join(argv[:5]) + " <ports> " + " ".join(argv[6:-len(hosts) - 2])
        + " -oX <root-only file> " + " ".join(hosts))

    def opened(cg_rel: str) -> bool:
        if nft_stdin(window_rules(cg_rel, hosts, window)) != 0:
            say("  hostfw window: nft add element failed")
            return False
        say(f"  hostfw window open: {cg_rel} -> {len(hosts)} address(es), closes by "
            f"itself after {window} min")
        return True
    return run_service(argv, unit, subnet, xml_path, timeout, opened=opened)


def run_unit(gw: str, window: int, timeout: int, every: int = 15) -> int:
    """The local unit in its slice: the slice started first and its cgroup made the
    hostfw window (so the window holds before the unit's first packet), then the unit
    started and waited for (a line every `every` s; systemctl killed after `timeout` s,
    the slice is stopped by close_window). systemctl's stderr: 5 lines, masked."""
    rc, _ = _cmd([SYSTEMCTL, "start", TOOL_SLICE])
    t0 = time.monotonic()
    while not os.path.isdir(os.path.join(CGROOT, TOOL_CG)):
        if rc != 0 or time.monotonic() - t0 > 15:
            say(f"  slice {TOOL_SLICE} did not start")
            return 2
        time.sleep(0.1)
    if nft_stdin(window_rules(TOOL_CG, [gw], window)) != 0:
        say("  hostfw window: nft add element failed")
        return 2
    say(f"  hostfw window open: {TOOL_CG} -> {gw}, closes by itself after {window} min")
    _cmd([SYSTEMCTL, "reset-failed", TOOL_UNIT])
    say(f"  systemctl start {TOOL_UNIT}")
    err_f = tempfile.TemporaryFile()
    p = subprocess.Popen([SYSTEMCTL, "start", TOOL_UNIT], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=err_f,
                         env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"})
    nxt = every
    while p.poll() is None:
        time.sleep(0.5)
        el = time.monotonic() - t0
        if el >= nxt:
            say(f"  ... the router tool running {int(el)} s")
            nxt += every
        if el > timeout:
            p.kill()
            p.wait()
            say(f"  systemctl killed after {timeout} s (the slice is stopped next)")
    err_f.seek(0)
    err = err_f.read(1 << 16).decode("utf-8", "replace")
    err_f.close()
    for line in err.splitlines()[:5]:
        say("  systemctl: " + mask_line(clean(line, 160)))
    return p.returncode


def parse_ports(text: str) -> dict:
    """nmap -oX of a port scan -> {ip: {"open": [{proto, port, service, product}],
    "maybe": n open|filtered udp, "os": best guess or ""}}; printable ASCII, no MACs."""
    root = ET.fromstring(text)
    out = {}
    for h in root.iter("host"):
        ip = None
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                try:
                    ip = str(ipaddress.IPv4Address(a.get("addr", "")))
                except ValueError:
                    ip = None
        if not ip:
            continue
        rec = {"open": [], "maybe": 0, "os": ""}
        for pt in h.iter("port"):
            st = pt.find("state")
            state = st.get("state") if st is not None else ""
            proto = pt.get("protocol")
            try:
                port = int(pt.get("portid", ""))
            except ValueError:
                continue
            if proto not in ("tcp", "udp"):
                continue
            if state == "open|filtered":
                rec["maybe"] += 1
                continue
            if state != "open":
                continue
            sv = pt.find("service")
            name = prod = ""
            if sv is not None:
                name = sv.get("name") or ""
                prod = " ".join(x for x in (sv.get("product"), sv.get("version")) if x)
                if sv.get("tunnel") == "ssl" and name in ("http", "https"):
                    name = "https"
            rec["open"].append({"proto": proto, "port": port,
                                "service": clean(ANY_MAC.sub("<mac>", name), 20),
                                "product": clean(ANY_MAC.sub("<mac>", prod), 40)})
        best = None
        for m in h.iter("osmatch"):
            try:
                acc = int(m.get("accuracy", "0"))
            except ValueError:
                acc = 0
            if best is None or acc > best[0]:
                best = (acc, m.get("name") or "")
        if best and best[1]:
            rec["os"] = f"{clean(ANY_MAC.sub('<mac>', best[1]), 50)} ({best[0]}%)"
        rec["open"].sort(key=lambda o: (o["proto"], o["port"]))
        out[ip] = rec
    return out


def risks(rec: dict) -> list:
    """-> [(level, "tcp 23", what, do)] for one device, worst first."""
    out, seen, web, tls = [], set(), False, False
    for o in rec["open"]:
        key = (o["proto"], o["port"])
        r = RISK_PORT.get(key)
        if r is None and o["service"] in RISK_NAME:
            r = RISK_PORT[RISK_NAME[o["service"]]]
        if o["service"] in ("http", "http-proxy", "http-alt"):
            web = True
        if o["service"] == "https" or o["port"] == 443:
            tls = True
        if r and (r[1], o["proto"]) not in seen:
            seen.add((r[1], o["proto"]))
            out.append((r[0], f"{o['proto']} {o['port']}", r[1], r[2]))
    if web and not tls:
        ports = ", ".join(str(o["port"]) for o in rec["open"]
                          if o["service"] in ("http", "http-proxy", "http-alt"))
        out.append((HTTP_ONLY[0], f"tcp {ports}", HTTP_ONLY[1], HTTP_ONLY[2]))
    out.sort(key=lambda r: LEVEL_RANK[r[0]])
    return out


def ports_report(scanned: dict, macs: dict, key: bytes, gw: str, last: dict, today: str,
                 makers: dict):
    """-> (lines, risk lines, new port list per device id). macs / makers: ip -> MAC /
    maker from the discovery; last / new: {device id: {"date", "open": ["tcp/53", ..]}}."""
    lines, fix, keep = [], [], {}
    for ip in sorted(scanned, key=ipaddress.IPv4Address):
        rec = scanned[ip]
        role = "router" if ip == gw else ""
        head = f"  {ip:<16} {role:<7} {clean(makers.get(ip, ''), 28):<28}"
        lines.append(head + (f" os: {rec['os']}" if rec["os"] else " os: not known"))
        if not rec["open"]:
            lines.append("    no open port found" + (f" ({rec['maybe']} udp open|filtered: "
                                                     "no answer, not known)" if rec["maybe"]
                                                     else ""))
        for o in rec["open"]:
            lines.append(f"    {o['proto']} {o['port']:<6} {o['service']:<16} {o['product']}")
        if rec["open"] and rec["maybe"]:
            lines.append(f"    + {rec['maybe']} udp open|filtered (no answer: not known)")
        mac = macs.get(ip)
        did = dev_id(key, mac) if mac else None
        now = sorted(f"{o['proto']}/{o['port']}" for o in rec["open"])
        old = last.get(did) if did and isinstance(last.get(did), dict) else None
        if old is not None and isinstance(old.get("open"), list):
            new = [x for x in now if x not in old["open"]]
            gone = [x for x in old["open"] if x not in now]
            when = clean(old.get("date", "?"), 10)
            if new or gone:
                lines.append(f"    since {when}: new open " + (" ".join(new) or "-")
                             + " | closed " + (" ".join(gone) or "-"))
            else:
                lines.append(f"    since {when}: no change")
        elif did:
            lines.append("    first port scan of this device")
        if did:
            keep[did] = {"date": today, "open": now}
        for level, where, what, do in risks(rec):
            fix.append(f"  [{level}] {ip} {where}: {what}")
            fix.append(f"         what to do: {do}")
    return lines, fix, keep


def with_signals(fn):
    """SIGTERM / SIGHUP -> SystemExit, so the window is closed in `finally` too."""
    def stop(signum, _frame):
        raise SystemExit(128 + signum)
    old = {s: signal.signal(s, stop) for s in (signal.SIGTERM, signal.SIGHUP)}
    try:
        return fn()
    finally:
        for s, h in old.items():
            signal.signal(s, h)


# --- main ---------------------------------------------------------------------------------

def _cmd(argv: list) -> tuple:
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=15,
                           env={"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C"})
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def hostfw_enforce() -> bool:
    rc, out = _cmd([NFT, "list", "chain", "inet", "hostfw", "enforce"])
    return rc == 0 and "reject" in out


def vpn_connected() -> bool:
    rc, out = _cmd([MULLVAD, "status"])
    return rc == 0 and out.lstrip().startswith("Connected")


USAGE = ("usage: sudo tools/lan-scan.py [--ports [ADDRESS] | --thorough ADDRESS | --router-tool |"
         " --restore]\n"
         "  (none)              the devices on this network (ARP discovery)\n"
         "  --ports [ADDRESS]   + quick port / service scan of every device, or one\n"
         "  --thorough ADDRESS  + full port scan of one device (all tcp ports, up to 45 min)\n"
         "  --router-tool       start the local router tool's unit (not in this repo), 2 min\n"
         "  --restore           close a scan window left open (Mullvad, hostfw sets)")


def parse_args(argv: list):
    """-> (mode, address or None) or None on a usage error. mode: discover / quick /
    thorough / router / restore."""
    if not argv:
        return "discover", None
    if argv == ["--restore"]:
        return "restore", None
    if argv == ["--router-tool"]:
        return "router", None
    if argv[0] in ("--ports", "--thorough") and len(argv) <= 2:
        addr = argv[1] if len(argv) == 2 else None
        if argv[0] == "--thorough" and addr is None:
            return None
        if addr is not None:
            try:
                addr = str(ipaddress.IPv4Address(addr))
            except ValueError:
                return None
        return ("quick" if argv[0] == "--ports" else "thorough"), addr
    return None


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parsed = parse_args(argv)
    if parsed is None:
        print(USAGE, file=sys.stderr)
        return 2
    mode, addr = parsed
    if os.geteuid() != 0:
        print("lan-scan: run with sudo (starts nmap's service; hostfw / Mullvad for a scan)",
              file=sys.stderr)
        return 2
    os.umask(0o077)
    if mode == "restore":
        bad = close_window()
        for b in bad:
            say(f"FAIL: {b}")
        say("restore: done" if not bad else "restore: NOT complete")
        return 0 if not bad else 2
    tools = (NMAP, NFT, MULLVAD) + ((SYSTEMD_RUN, SYSTEMCTL, FIREWALL_CMD, NMAP_SERVICES)
                                    if mode != "discover" else ())
    for tool in tools:
        if not os.path.exists(tool):
            say(f"lan-scan: {tool} missing")
            return 2
    title = {"discover": "discovery", "router": "router tool"}.get(mode, mode + " port scan")
    say(f"== lan-scan ({title})  "
        f"{datetime.datetime.now().isoformat(timespec='seconds')}")
    with open(ROUTE) as f:
        up = uplink(f.read())
    with open(ARP) as f:
        gw_mac = arp_mac(f.read(), up[1], up[0]) if up else None
    why = refuse(up, hostfw_enforce(), vpn_connected(), gw_mac)
    lan_state = None
    if not why and mode != "discover":
        if os.path.exists(marker_path()):
            say("a scan window was left open: closing it first")
            for b in close_window():
                say(f"STOP: {b}")
                return 2
        lan_state = mullvad_lan()
        why = refuse_ports(uplink_zone(up[0]), scan_sets_loaded(), restore_unit_ok(), lan_state)
    if why:
        say(f"STOP: {why}")
        return 1
    dev, gw, subnet = up
    if addr is not None and ipaddress.IPv4Address(addr) not in subnet:
        say(f"STOP: {addr} is not in this network ({subnet})")
        return 1
    os.makedirs(ETC, mode=0o755, exist_ok=True)
    try:
        key = load_key(KEY)
        known = parse_known(read_text(KNOWN))
    except (OSError, ValueError) as e:
        say(f"lan-scan: {e}")
        return 2
    nid = net_id(key, gw_mac, subnet)
    id8 = nid[:8]
    today = datetime.date.today().isoformat()
    say(f"network: id {id8} (router MAC + subnet, no name shown), {subnet} on {dev}, router {gw}")
    keep_files = True
    if nid in known:
        say(f"owner's consent: given {known[nid]}")
    else:
        say("This network is not on the consent list. Scan only your own network, or one")
        say("whose owner agrees (a scan of someone else's network can be against the law).")
        say("  1  yes, the owner agrees: scan, and remember this network")
        say("  2  yes, this time only (best for someone else's network: nothing kept)")
        say("  0  stop, scan nothing")
        a = ask()
        if a == "0":
            say("stopped: nothing scanned")
            return 1
        keep_files = a == "1"
        if a == "1":
            known[nid] = today
            write_root(KNOWN, render_known(known))
            say(f"consent list: {KNOWN} ({len(known)} network(s))")
    if mode == "router":
        if not keep_files:
            say("STOP: the router tool needs a remembered network (answer 1)")
            return 1
        d = os.path.join(VAR, id8)
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(VAR, 0o700)
        return with_signals(lambda: _router_tool(d, gw, lan_state, subnet,
                                                 router_tag(gw_mac)))
    if keep_files:
        d = os.path.join(VAR, id8)
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(VAR, 0o700)
    else:
        d = tempfile.mkdtemp(prefix="once-", dir=work_dir())   # this time only: removed below
    try:
        return _run(mode, addr, d, keep_files, key, dev, gw, subnet, today, lan_state, gw_mac)
    finally:
        if not keep_files:
            shutil.rmtree(d, ignore_errors=True)


def _run(mode, addr, d, keep_files, key, dev, gw, subnet, today, lan_state, gw_mac) -> int:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    xml_path = os.path.join(d, f"{stamp}-discovery.xml")
    say(f"== discovery: ARP ping of {subnet} (about 5-30 s)")
    try:
        rc = run_nmap(discover_argv(dev, subnet), f"{SCAN_PREFIX}{stamp}-arp", subnet,
                      xml_path)
        if rc != 0:
            say(f"STOP: nmap exit {rc}")
            return 2
        os.chmod(xml_path, 0o600)
        with open(xml_path, encoding="utf-8", errors="replace") as f:
            hosts = parse_xml(f.read())
    except (OSError, ET.ParseError) as e:
        say(f"STOP: nmap's XML: {e}")
        return 2
    state_path = os.path.join(d, "devices.json")
    try:
        last = json.loads(read_text(state_path) or "{}") if keep_files else {}
    except (ValueError, OSError):
        last = {}
    lines, keep = report(hosts, key, gw, last if isinstance(last, dict) else {}, today)
    n_dev = sum(1 for h in hosts if h["mac"])
    say(f"== devices up: {n_dev} besides this laptop (address, role, maker, since)")
    for line in lines:
        say(line)
    new = sum(1 for line in lines if line.endswith("NEW"))
    gone = sum(1 for line in lines if " gone " in line)
    say(f"new since the last scan: {new} | gone: {gone}")
    if keep_files:
        write_root(state_path, json.dumps(keep, indent=1, sort_keys=True) + "\n")
        write_root(os.path.join(d, f"{stamp}-report.txt"), "\n".join(lines) + "\n")
    if mode == "discover":
        say("this time only: nothing kept" if not keep_files else
            f"kept (root only): {d}/  (nmap XML with MACs, device list, report)")
        return 0
    targets = [h["ip"] for h in hosts if h["mac"]]
    if addr is not None:
        if addr not in targets:
            say(f"STOP: {addr} did not answer the ARP ping (not up, or this laptop)")
            return 1
        targets = [addr]
    if not targets:
        say("no device to scan (only this laptop answered)")
        return 0
    net = (gw, subnet, gw_mac)
    return with_signals(lambda: _ports(mode, targets, hosts, d, keep_files, key, dev, net,
                                       today, lan_state, stamp))


def _ports(mode, targets, hosts, d, keep_files, key, dev, net, today, lan_state,
           stamp) -> int:
    gw, subnet, gw_mac = net
    plan = PLANS[mode]
    try:
        with open(NMAP_SERVICES, encoding="utf-8", errors="replace") as f:
            spec = port_spec(f.read(), plan)
    except (OSError, ValueError) as e:
        say(f"STOP: {e}")
        return 2
    window = plan["window"]
    n_tcp = "all 65535" if not plan["tcp"] else f"top {plan['tcp']}"
    say(f"== {mode} port scan of {len(targets)} device(s): tcp {n_tcp} + udp top "
        f"{plan['udp']}, services, OS guess (up to {plan['host_timeout']} min per device)")
    say("for the scan only, and back after it (also on Ctrl-C, an error, a reboot):")
    if lan_state == "block":
        say("  Mullvad: local network sharing block -> allow. Internet traffic stays in the")
        say("    tunnel; the VPN is not turned off. Safety timer: back to block after "
            f"{window + 2} min at the latest")
    else:
        say("  Mullvad: local network sharing is already allow (your setting): not changed")
    say(f"  hostfw: only this scan, only to {', '.join(targets)}; closes by itself after "
        f"{window} min")
    say("  inbound: not changed (firewalld zone drop: nothing new from the LAN gets in)")
    if mode == "thorough":
        say("  thorough: all tcp ports of one device, can take up to 45 min")
    say("  1  go")
    say("  0  stop, scan nothing")
    if ask(choices=("1", "0")) != "1":
        say("stopped: nothing scanned, nothing changed")
        return 1
    unit = f"{SCAN_PREFIX}{stamp}-ports"
    xml_path = os.path.join(d, f"{stamp}-{mode}-ports.xml")
    t_start = int(time.time())
    bad = []
    rc = 2
    try:
        if lan_state == "block":
            os.makedirs(VAR, mode=0o700, exist_ok=True)     # "this time only" made none
            os.chmod(VAR, 0o700)
            write_root(marker_path(), f"block {t_start}\n")
            if safety_start(window + 2) != 0:
                say("STOP: the safety timer did not start: nothing changed")
                os.unlink(marker_path())
                return 2
            _cmd([MULLVAD, "lan", "set", "allow"])
            if mullvad_lan() != "allow":
                say("STOP: Mullvad's local network sharing did not change to allow")
                return 2
            say("Mullvad: local network sharing allow (for the scan)")
        write_public(os.path.join(RUN_DIR, "lan-scan.active"),
                     json.dumps({"start": t_start, "until": t_start + 60 * (window + 2),
                                 "kind": mode}) + "\n")
        say(f"== nmap ({time.strftime('%H:%M:%S')})")
        rc = run_scoped(ports_argv(dev, spec, plan, targets), unit, subnet, targets,
                        xml_path, window, 60 * window)
    except KeyboardInterrupt:
        say("stopped (Ctrl-C)")
        rc = 130
    finally:
        bad = close_window(f"{unit}.service")
        t_end = int(time.time())
        try:
            os.unlink(os.path.join(RUN_DIR, "lan-scan.active"))
        except FileNotFoundError:
            pass
        write_public(os.path.join(RUN_DIR, "lan-scan.last"),
                     json.dumps({"start": t_start, "end": t_end, "kind": mode}) + "\n")
        say(f"window closed: hostfw scan sets empty, nmap's service stopped "
            f"({t_end - t_start} s)")
        for b in bad:
            say(f"FAIL: {b}")
    if bad:
        return 2
    if rc != 0:
        say(f"STOP: nmap exit {rc}")
        return 2
    try:
        os.chmod(xml_path, 0o600)
        with open(xml_path, encoding="utf-8", errors="replace") as f:
            scanned = parse_ports(f.read())
    except (OSError, ET.ParseError) as e:
        say(f"STOP: nmap's XML: {e}")
        return 2
    ports_path = os.path.join(d, "ports.json")
    try:
        last = json.loads(read_text(ports_path) or "{}") if keep_files else {}
    except (ValueError, OSError):
        last = {}
    macs = {h["ip"]: h["mac"] for h in hosts if h["mac"]}
    makers = {h["ip"]: ("random MAC" if random_mac(h["mac"]) else (h["vendor"] or "unknown maker"))
              for h in hosts if h["mac"]}
    lines, fix, keep = ports_report(scanned, macs, key, gw, last if isinstance(last, dict)
                                    else {}, today, makers)
    say(f"== open ports: {sum(len(r['open']) for r in scanned.values())} on "
        f"{len(scanned)} device(s)")
    for line in lines:
        say(line)
    say("== what to fix, in plain words (to tell the network's owner)")
    for line in fix or ["  nothing risky found in the scanned ports"]:
        say(line)
    levels = collections_count(fix)
    say(f"risky: {levels['high']} high | {levels['medium']} medium | {levels['info']} info")
    if not keep_files:
        say("this time only: nothing kept")
        return 0
    old = last if isinstance(last, dict) else {}
    write_root(ports_path, json.dumps({**old, **keep}, indent=1, sort_keys=True) + "\n")
    if gw_mac:
        try:
            how = share_summary(os.path.basename(d), router_tag(gw_mac), subnet,
                                gw, summary_entry(scanned, macs, makers, key, gw, old,
                                                  int(time.time()), mode), int(time.time()))
            say(f"for sectop (ports box): {SHARE} ({how}, no MAC)")
        except OSError as e:
            say(f"for sectop: not written ({e})")
    write_root(os.path.join(d, f"{stamp}-{mode}-ports-report.txt"),
               "\n".join(lines + [""] + fix) + "\n")
    say(f"kept (root only): {d}/  (nmap XML, open ports per device, report)")
    return 0


def _router_tool(d: str, gw: str, lan_state, subnet=None, tag: str = "") -> int:
    """--router-tool: the window for the router only, the local unit started in it, its
    output read from a root-only file, cleaned and masked. What the unit sends and how it
    logs in is its own business (not in this repo): its secrets never pass through here."""
    props = unit_props()
    why = unit_problem(props, gw) or unit_file_problem(props.get("FragmentPath", ""))
    if why:
        say(f"STOP: {why}")
        return 2
    stamp = time.strftime("%Y%m%d-%H%M%S")
    window = TOOL_WINDOW
    say(f"== router tool for {gw}: {TOOL_UNIT} (local), in {TOOL_SLICE}")
    say("  checked: oneshot, own slice, not root, no capabilities, no new privileges,")
    say(f"    read-only system, IP to {gw} only")
    say("for the tool only, and back after it (also on Ctrl-C, an error, a reboot):")
    if lan_state == "block":
        say("  Mullvad: local network sharing block -> allow. Internet traffic stays in the")
        say(f"    tunnel. Safety timer: back to block after {window + 2} min at the latest")
    else:
        say("  Mullvad: local network sharing is already allow (your setting): not changed")
    say(f"  hostfw: only this slice, only to {gw}; closes by itself after {window} min")
    say("  1  go")
    say("  0  stop, nothing sent")
    if ask(choices=("1", "0")) != "1":
        say("stopped: nothing sent, nothing changed")
        return 1
    t_start = int(time.time())
    bad = []
    rc = 2
    try:
        private_dir(TOOL_OUT_DIR)
        drop_output()
        if lan_state == "block":
            write_root(marker_path(), f"block {t_start}\n")
            if safety_start(window + 2) != 0:
                say("STOP: the safety timer did not start: nothing changed")
                os.unlink(marker_path())
                return 2
            _cmd([MULLVAD, "lan", "set", "allow"])
            if mullvad_lan() != "allow":
                say("STOP: Mullvad's local network sharing did not change to allow")
                return 2
            say("Mullvad: local network sharing allow (for the tool)")
        write_public(os.path.join(RUN_DIR, "lan-scan.active"),
                     json.dumps({"start": t_start, "until": t_start + 60 * (window + 2),
                                 "kind": "router"}) + "\n")
        say(f"== tool ({time.strftime('%H:%M:%S')})")
        rc = run_unit(gw, window, TOOL_TIMEOUT)
    except KeyboardInterrupt:
        say("stopped (Ctrl-C)")
        rc = 130
    except OSError as e:
        say(f"STOP: {e}")
        rc = 2
    finally:
        bad = close_window(TOOL_SLICE)
        t_end = int(time.time())
        try:
            os.unlink(os.path.join(RUN_DIR, "lan-scan.active"))
        except FileNotFoundError:
            pass
        write_public(os.path.join(RUN_DIR, "lan-scan.last"),
                     json.dumps({"start": t_start, "end": t_end, "kind": "router"}) + "\n")
        say(f"window closed: hostfw scan sets empty, slice stopped ({t_end - t_start} s)")
        for b in bad:
            say(f"FAIL: {b}")
    read_err = ""
    try:
        text = read_text(TOOL_OUT, limit=TOOL_MAX) or ""
    except (OSError, ValueError) as e:
        read_err, text = clean(e, 160), ""
    finally:
        drop_output()
    lines = tool_lines(text)
    n_other, other = other_lines(text)
    if bad:
        return 2
    say(f"== the router tool ({len(lines)} line(s))")
    for line in lines or ["  none"]:
        say(line)
    if n_other:
        say(f"other output: {n_other} line(s), the first {len(other)} masked:")
        for line in other:
            say(line)
    if read_err:
        say(f"STOP: the tool's output not read (the unit needs UMask=0077): {read_err}")
        return 2
    if rc != 0:
        say(f"STOP: router tool exit {rc}")
        return 2
    write_root(os.path.join(d, f"{stamp}-router-tool.txt"), "\n".join(lines) + "\n")
    say(f"kept (root only): {d}/{stamp}-router-tool.txt")
    devs, counts, dropped = tool_devices(text, subnet)
    if not devs and counts is None:
        say("device records: none from the tool (sectop's devices box not changed)")
        return 0
    how = share_router(os.path.basename(d), tag, subnet, gw, devs, counts, t_end)
    more = f", {counts['remembered']} remembered (not active, not listed)" if counts else ""
    say(f"device records: {len(devs)} kept for sectop{more}; {dropped} dropped (bad / too "
        "many); MACs not shown here")
    say(f"  {ROUTER_SHARE} ({how})")
    return 0


def collections_count(fix: list) -> dict:
    n = {"high": 0, "medium": 0, "info": 0}
    for line in fix:
        m = re.match(r"\s+\[(high|medium|info)\]", line)
        if m:
            n[m.group(1)] += 1
    return n


if __name__ == "__main__":
    sys.exit(main())

"""tools/lan-scan.py: refusals, ids, consent list, nmap XML,
report; port scan: port lists, nmap argv, scan window, risky services, the whole run.

Addresses: made up (10.9.8.0/24, .private-info-allow) and RFC 5737; MACs: RFC 7042
documentation MACs, the random (locally administered) ones built at run time.
"""
import contextlib
import importlib.machinery
import importlib.util
import io
import ipaddress
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, path)
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


LS = load("lan_scan", os.path.join(ROOT, "tools", "lan-scan.py"))

NET = "10.9.8.0/24"
GW, ME, PHONE, TV = "10.9.8.1", "10.9.8.23", "10.9.8.40", "10.9.8.41"
DOC = "00:00:5e:00:53:"                       # RFC 7042 documentation MACs
GW_MAC, TV_MAC = DOC + "01", DOC + "02"
RND_MAC = ":".join(["02", "00", "00", "00", "00", "07"])     # locally administered
KEY = b"k" * 32


def hexip(ip):
    """/proc/net/route field: the address as a host-order u32."""
    return f"{struct.unpack('=I', ipaddress.IPv4Address(ip).packed)[0]:08X}"


def route(*rows):
    head = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    return head + "".join(f"{d}\t{hexip(dst)}\t{hexip(gw)}\t{fl:04X}\t0\t0\t{m}\t"
                          f"{hexip(ipaddress.IPv4Network(f'0.0.0.0/{plen}').netmask)}"
                          "\t0\t0\t0\n" for d, dst, gw, fl, m, plen in rows)


ROUTES = route(("wg0-mullvad", "0.0.0.0", "0.0.0.0", 1, 0, 0),     # last: prefix length
               ("wlo1", "0.0.0.0", GW, 3, 600, 0),
               ("wlo1", "10.9.8.0", "0.0.0.0", 1, 600, 24),
               ("wlo1", "10.9.0.0", "0.0.0.0", 1, 600, 16))
ARP = ("IP address       HW type     Flags       HW address            Mask     Device\n"
       f"{GW}         0x1         0x2         {GW_MAC.upper()}     *        wlo1\n"
       f"{PHONE}        0x1         0x0         00:00:00:00:00:00     *        wlo1\n")


def xml(hosts):
    """nmap -sn -oX output (the parts read)."""
    out = ['<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sn">']
    for ip, mac, vendor, state in hosts:
        out.append(f'<host><status state="{state}" reason="arp-response"/>'
                   f'<address addr="{ip}" addrtype="ipv4"/>')
        if mac:
            v = f' vendor="{vendor}"' if vendor else ""
            out.append(f'<address addr="{mac.upper()}" addrtype="mac"{v}/>')
        out.append("<hostnames/></host>")
    out.append("</nmaprun>")
    return "".join(out)


SCAN = xml([(GW, GW_MAC, "ICANN, IANA Department", "up"), (ME, None, "", "up"),
            (PHONE, RND_MAC, "", "up"), (TV, TV_MAC, "Some Maker\u00e9", "up"),
            ("10.9.8.99", DOC + "09", "x", "down")])


class NetworkTest(unittest.TestCase):
    def test_uplink(self):
        dev, gw, subnet = LS.uplink(ROUTES)
        self.assertEqual((dev, gw, str(subnet)), ("wlo1", GW, NET))
        self.assertIsNone(LS.uplink(route(("wg0-mullvad", "0.0.0.0", "10.9.8.1", 3, 0, 0))))

    def test_arp(self):
        self.assertEqual(LS.arp_mac(ARP, GW, "wlo1"), GW_MAC)
        self.assertIsNone(LS.arp_mac(ARP, PHONE, "wlo1"))          # incomplete
        self.assertIsNone(LS.arp_mac(ARP, GW, "enp44s0"))

    def test_refusals(self):
        up = LS.uplink(ROUTES)
        self.assertEqual(LS.refuse(up, True, True, GW_MAC), "")
        self.assertIn("enforce", LS.refuse(up, False, True, GW_MAC))
        self.assertIn("Mullvad", LS.refuse(up, True, False, GW_MAC))
        self.assertIn("no IPv4 default route", LS.refuse(None, True, True, None))
        self.assertIn("ARP entry", LS.refuse(up, True, True, None))
        big = ("wlo1", GW, ipaddress.IPv4Network("10.9.0.0/21"))
        self.assertIn("larger than a /22", LS.refuse(big, True, True, GW_MAC))
        ok22 = ("wlo1", GW, ipaddress.IPv4Network("10.9.8.0/22"))
        self.assertEqual(LS.refuse(ok22, True, True, GW_MAC), "")
        for net in ("100.64.0.0/10", "198.51.100.0/24"):
            pub = ("wlo1", GW, ipaddress.IPv4Network(net))
            self.assertIn("not a private", LS.refuse(pub, True, True, GW_MAC))
        self.assertIn("tunnel or a bridge", LS.refuse(("virbr0",) + up[1:], True, True, GW_MAC))

    def test_ids(self):
        a = LS.net_id(KEY, GW_MAC, NET)
        self.assertRegex(a, r"^[0-9a-f]{64}$")
        self.assertNotEqual(a, LS.net_id(KEY, TV_MAC, NET))
        self.assertNotEqual(a, LS.net_id(KEY, GW_MAC, "10.9.8.0/23"))
        self.assertNotEqual(a, LS.net_id(b"x" * 32, GW_MAC, NET))
        self.assertEqual(LS.dev_id(KEY, GW_MAC.upper()), LS.dev_id(KEY, GW_MAC))
        self.assertTrue(LS.random_mac(RND_MAC))
        self.assertFalse(LS.random_mac(GW_MAC))

    def test_argv(self):
        argv = LS.discover_argv("wlo1", ipaddress.IPv4Network(NET))
        self.assertEqual(argv, [LS.NMAP, "--privileged", "-sn", "-PR", "-n", "-e", "wlo1",
                                "--max-retries", "2", "-oX", "-", NET])

    def test_nmap_service_least_privilege(self):
        """audit 2026-12-05: nmap is never root. Its own transient service: throwaway
        user, CAP_NET_RAW + CAP_NET_ADMIN only, read-only system, IP to the subnet only,
        XML on stdout (handed-over root file), started through python (no SELinux domain
        change under NoNewPrivileges)."""
        inner = LS.discover_argv("wlo1", ipaddress.IPv4Network(NET))
        sv = LS.service_argv("lan-scan-nmap-1-arp", NET, 600, inner)
        cut = sv.index("--")
        opts, cmd = sv[:cut], sv[cut + 1:]
        self.assertEqual(opts[:8], [LS.SYSTEMD_RUN, "--quiet", "--pipe", "--wait",
                                    "--collect", "--unit=lan-scan-nmap-1-arp",
                                    "--slice=system.slice", "--service-type=exec"])
        props = {o[len("--property="):] for o in opts if o.startswith("--property=")}
        for p in ("DynamicUser=yes", "NoNewPrivileges=yes", "ProtectSystem=strict",
                  "ProtectHome=yes", "PrivateDevices=yes", "PrivateTmp=yes",
                  "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN",
                  "AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN",
                  "SystemCallFilter=@system-service", "RestrictNamespaces=yes",
                  "IPAddressDeny=any", f"IPAddressAllow={NET}", "RuntimeMaxSec=660"):
            self.assertIn(p, props)
        self.assertFalse([p for p in props if p.startswith(("User=", "Group="))])
        self.assertNotIn("CAP_SYS_ADMIN", " ".join(props))
        self.assertEqual(cmd[:5], [LS.PYTHON, "-I", "-B", "-c", LS.go_wrapper(LS.NMAP)])
        self.assertEqual(cmd[5:], inner)
        self.assertTrue(LS.SCAN_PREFIX.startswith("lan-scan-nmap-"))
        with open(ROOT + "/tools/lan-scan.py") as f:
            self.assertNotIn("--scope", f.read())

    def test_no_tmp_file_for_the_service(self):
        """Files handed to nmap's service (--pipe: stdout, stderr) never come from /tmp:
        systemd may not use them (SELinux user_tmp_t) and drops off D-Bus (host
        2026-12-06). stderr and the "this time only" directory: work_dir() in /run."""
        with open(os.path.join(ROOT, "tools", "lan-scan.py")) as f:
            text = f.read()
        body = text[text.index("def run_service("):text.index("\ndef _say_err(")]
        self.assertIn("tempfile.TemporaryFile(dir=work_dir())", body)
        self.assertNotIn("TemporaryFile()", body)
        self.assertIn('tempfile.mkdtemp(prefix="once-", dir=work_dir())', text)
        self.assertNotIn('mkdtemp(prefix="lan-scan-")', text)

    def test_go_wrapper(self):
        """Inside the service: only the nmap path, only after "go"; nmap's stdin is
        /dev/null."""
        code = LS.go_wrapper("/bin/sh")

        def run(path, stdin, *args):
            return subprocess.run([sys.executable, "-I", "-c", code, path, *args],
                                  input=stdin, capture_output=True, text=True, timeout=30)
        r = run("/bin/sh", "go\n", "-c", "read x || echo stdin-empty; echo ran")
        self.assertEqual((r.returncode, r.stdout), (0, "stdin-empty\nran\n"))
        self.assertEqual(run("/bin/sh", "no\n", "-c", "echo ran").returncode, 3)
        self.assertEqual(run("/bin/echo", "go\n", "ran").returncode, 3)   # not nmap's path
        self.assertEqual(run("/bin/sh", "", "-c", "echo ran").returncode, 3)

    def test_caps_text(self):
        self.assertEqual(LS.caps_text("0000000000003000"), "net_admin net_raw")
        self.assertEqual(LS.caps_text("0000000000000000"), "none")
        self.assertEqual(LS.caps_text("0000000000203000"), "net_admin net_raw cap21")
        self.assertEqual(LS.caps_text("zz"), "?")


class FilesTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = d.name

    def test_key_made_once_root_only(self):
        p = os.path.join(self.d, "k")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            k = LS.load_key(p)
        self.assertIn("made (root 0600, random)", out.getvalue())
        self.assertEqual(len(k), 32)
        self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        self.assertEqual(LS.load_key(p), k)
        os.chmod(p, 0o644)
        with self.assertRaises(ValueError):
            LS.load_key(p)

    def test_known(self):
        known = {"a" * 64: "2026-11-27"}
        text = LS.render_known(known)
        self.assertEqual(LS.parse_known(text + "junk\nab 1\n"), known)
        self.assertEqual(LS.parse_known(None), {})

    def test_ask(self):
        tty, lines = os.path.join(self.d, "tty"), []
        for answer, want in (("1\n", "1"), (" 2 \n", "2"), ("", "0"), ("y\nyes\n9\n", "0")):
            with open(tty, "w") as f:
                f.write(answer)
            self.assertEqual(LS.ask(tty, out=lines.append), want, answer)
        self.assertTrue(all(line.endswith(":") or "is not" in line for line in lines))


class ReportTest(unittest.TestCase):
    def test_parse_up_hosts_only(self):
        hosts = LS.parse_xml(SCAN)
        self.assertEqual([h["ip"] for h in hosts], [GW, ME, PHONE, TV])
        self.assertEqual(hosts[1]["mac"], None)
        self.assertEqual(hosts[3]["vendor"], "Some Maker?")       # printable ASCII only

    def test_first_scan_then_new_and_gone(self):
        lines, keep = LS.report(LS.parse_xml(SCAN), KEY, GW, {}, "2026-11-27")
        text = "\n".join(lines)
        self.assertIn(f"{GW:<16} router  ICANN, IANA Department", text)
        self.assertIn(f"{ME:<16} this laptop", text)
        self.assertIn(f"{PHONE:<16}         random MAC", text)
        self.assertEqual(text.count("first scan"), 3)
        for mac in (GW_MAC, TV_MAC, RND_MAC, GW_MAC.upper()):
            self.assertNotIn(mac, text)
            self.assertNotIn(mac, json.dumps(keep))
        self.assertEqual(len(keep), 3)
        # next scan: the TV gone, a new device
        new_mac = DOC + "05"
        scan2 = xml([(GW, GW_MAC, "ICANN, IANA Department", "up"), (PHONE, RND_MAC, "", "up"),
                     ("10.9.8.50", new_mac, "Other", "up")])
        lines, keep2 = LS.report(LS.parse_xml(scan2), KEY, GW, keep, "2026-11-28")
        text = "\n".join(lines)
        self.assertIn("known since 2026-11-27", text)
        self.assertTrue(any(line.endswith("NEW") and "10.9.8.50" in line for line in lines))
        self.assertIn(f"{TV:<16} gone    Some Maker", text)
        self.assertEqual(len(keep2), 4)
        self.assertFalse(keep2[LS.dev_id(KEY, TV_MAC)]["up"])
        # third scan: the TV still away = not "gone" again; back later = known
        lines, keep3 = LS.report(LS.parse_xml(scan2), KEY, GW, keep2, "2026-11-29")
        self.assertNotIn("gone", "\n".join(lines))
        lines, _ = LS.report(LS.parse_xml(SCAN), KEY, GW, keep3, "2026-11-30")
        self.assertIn(f"{TV:<16}         Some Maker?                  known since 2026-11-27",
                      "\n".join(lines))


class MainTest(unittest.TestCase):
    def test_usage_and_root(self):
        self.assertEqual(LS.main(["x"]), 2)
        if os.geteuid() != 0:
            self.assertEqual(LS.main([]), 2)

    def test_main_with_fake_tools(self):
        """The whole run as root with fake nmap / nft / mullvad and a fake network:
        2 = this time only keeps nothing, 1 = consent kept, files root-only, no MAC."""
        if os.geteuid() != 0:
            self.skipTest("root only (CI: the root run)")
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d))
        xml_text = SCAN.replace("\u00e9", "")
        tools = {"nmap": "case \" $* \" in *' -oX - '*) ;; *) exit 9;; esac\n"
                         f"printf '%s' '{xml_text}'\n"
                         f"echo 'MAC Address: {TV_MAC.upper()}' >&2\n",
                 "nft": "echo 'chain enforce { reject }'\n",
                 "mullvad": "echo 'Connected to relay'\n",
                 # nmap's service: its cgroup appears, then the command runs with this
                 # process's stdin / stdout / stderr (--pipe)
                 "systemd-run": "unit=; while [ \"$1\" != -- ]; do case $1 in --unit=*) "
                                "unit=${1#--unit=};; esac; shift; done; shift\n"
                                f"mkdir -p {d}/cg/system.slice/$unit.service\n"
                                "exec \"$@\"\n",
                 "systemctl": "exit 0\n"}
        for name, body in tools.items():
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/sh\n" + body)
            os.chmod(os.path.join(d, name), 0o755)
        with open(os.path.join(d, "route"), "w") as f:
            f.write(ROUTES)
        with open(os.path.join(d, "arp"), "w") as f:
            f.write(ARP)
        old = {k: getattr(LS, k) for k in ("ROUTE", "ARP", "NMAP", "NFT", "MULLVAD", "ETC",
                                           "KEY", "KNOWN", "VAR", "ask", "SYSTEMD_RUN",
                                           "SYSTEMCTL", "CGROOT", "PYTHON", "RUN_DIR")}
        self.addCleanup(lambda: [setattr(LS, k, v) for k, v in old.items()])
        LS.ROUTE, LS.ARP = os.path.join(d, "route"), os.path.join(d, "arp")
        LS.NMAP, LS.NFT, LS.MULLVAD = (os.path.join(d, n) for n in ("nmap", "nft", "mullvad"))
        LS.SYSTEMD_RUN, LS.SYSTEMCTL = os.path.join(d, "systemd-run"), os.path.join(d, "systemctl")
        LS.CGROOT, LS.PYTHON = os.path.join(d, "cg"), sys.executable
        LS.RUN_DIR = os.path.join(d, "run")
        LS.ETC = os.path.join(d, "etc")
        LS.KEY, LS.KNOWN, LS.VAR = LS.ETC + "/k", LS.ETC + "/known", os.path.join(d, "var")
        for answer in ("2", "1", "1"):
            LS.ask = lambda answer=answer: answer
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(LS.main([]), 0, out.getvalue())
            text = out.getvalue()
            for mac in (GW_MAC, TV_MAC, RND_MAC, TV_MAC.upper()):
                self.assertNotIn(mac, text)
            if answer == "2":
                self.assertIn("this time only: nothing kept", text)
                self.assertFalse(os.path.exists(LS.VAR))
                self.assertFalse(os.path.exists(LS.KNOWN))
        self.assertIn("owner's consent: given", text)
        [netdir] = os.listdir(LS.VAR)
        for p in [LS.KEY, LS.KNOWN] + [os.path.join(LS.VAR, netdir, n)
                                        for n in os.listdir(os.path.join(LS.VAR, netdir))]:
            self.assertEqual(os.stat(p).st_mode & 0o077, 0, p)

    def test_shebang_and_mode(self):
        p = os.path.join(ROOT, "tools", "lan-scan.py")
        with open(p) as f:
            self.assertEqual(f.readline(), "#!/usr/bin/python3 -IB\n")
        self.assertTrue(os.access(p, os.X_OK))


SERVICES = ("# fake nmap-services: name port/proto frequency\n"
            "http\t80/tcp\t0.48\nhttps\t443/tcp\t0.20\nssh\t22/tcp\t0.18\ntelnet\t23/tcp\t0.22\n"
            "rare\t9999/tcp\t0.0001\ndomain\t53/udp\t0.21\nupnp\t1900/udp\t0.03\n"
            "snmp\t161/udp\t0.43\nbroken\tx/udp\t0.9\n")


def ports_xml(hosts):
    """nmap -sS -sU -sV -O -oX output (the parts read): (ip, [(proto, port, state, name,
    product, tunnel)], os name or None)."""
    out = ['<?xml version="1.0"?><nmaprun scanner="nmap">']
    for ip, ports, os_name in hosts:
        out.append(f'<host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
                   f'<address addr="{GW_MAC.upper()}" addrtype="mac"/><ports>')
        for proto, port, state, name, prod, tunnel in ports:
            t = f' tunnel="{tunnel}"' if tunnel else ""
            out.append(f'<port protocol="{proto}" portid="{port}"><state state="{state}"/>'
                       f'<service name="{name}" product="{prod}"{t}/></port>')
        out.append("</ports>")
        if os_name:
            out.append(f'<os><osmatch name="{os_name}" accuracy="91"/>'
                       '<osmatch name="Other" accuracy="80"/></os>')
        out.append("</host>")
    out.append("</nmaprun>")
    return "".join(out)


PORTS = ports_xml([
    (GW, [("tcp", 53, "open", "domain", "dnsmasq", ""), ("tcp", 80, "open", "http",
           f"lighttpd {TV_MAC}", ""), ("udp", 1900, "open", "upnp", "", ""),
          ("udp", 161, "open|filtered", "snmp", "", ""), ("tcp", 22, "closed", "ssh", "", "")],
     "Linux 4.X"),
    (TV, [("tcp", 8443, "open", "http", "", "ssl"), ("tcp", 2323, "open", "telnet", "", "")],
     None)])


class PortScanTest(unittest.TestCase):
    def test_top_ports_and_spec(self):
        self.assertEqual(LS.top_ports(SERVICES, "tcp", 3), [23, 80, 443])
        self.assertEqual(LS.top_ports(SERVICES, "udp", 2), [53, 161])
        quick = LS.port_spec(SERVICES, LS.PLANS["quick"])
        self.assertEqual(quick, "T:22,23,80,443,9999,U:53,161,1900")
        self.assertEqual(LS.port_spec(SERVICES, LS.PLANS["thorough"]), "T:1-65535,U:53,161,1900")
        with self.assertRaises(ValueError):
            LS.port_spec("# nothing\n", LS.PLANS["quick"])

    def test_argv(self):
        argv = LS.ports_argv("wlo1", "T:80,U:53", LS.PLANS["quick"], [GW, TV])
        self.assertEqual(argv[:7], [LS.NMAP, "--privileged", "-sS", "-sU", "-p", "T:80,U:53",
                                    "-sV"])
        for opt in ("--version-light", "--osscan-limit", "-Pn", "-n", "-T4", "--send-ip"):
            self.assertIn(opt, argv)
        self.assertEqual(argv[argv.index("--host-timeout") + 1], "10m")
        self.assertEqual(argv[argv.index("-e") + 1], "wlo1")
        self.assertEqual(argv[-4:], ["-oX", "-", GW, TV])
        t = LS.ports_argv("wlo1", "T:1-65535,U:53", LS.PLANS["thorough"], [TV])
        self.assertNotIn("--version-light", t)
        self.assertEqual(t[t.index("--host-timeout") + 1], "40m")

    def test_window_rules(self):
        text = LS.window_rules("system.slice/lan-scan-nmap-1.service", [GW, TV], 15)
        self.assertEqual(text.splitlines(), [
            'add element inet hostfw lan_scan_cg { "system.slice/lan-scan-nmap-1.service" '
            'timeout 15m }',
            f"add element inet hostfw lan_scan4 {{ {GW} timeout 15m, {TV} timeout 15m }}"])

    def test_args(self):
        self.assertEqual(LS.parse_args([]), ("discover", None))
        self.assertEqual(LS.parse_args(["--ports"]), ("quick", None))
        self.assertEqual(LS.parse_args(["--ports", GW]), ("quick", GW))
        self.assertEqual(LS.parse_args(["--thorough", TV]), ("thorough", TV))
        self.assertEqual(LS.parse_args(["--restore"]), ("restore", None))
        self.assertEqual(LS.parse_args(["--router-tool"]), ("router", None))
        for bad in (["--thorough"], ["--ports", "x"], ["--ports", GW, TV], ["-x"],
                    ["--restore", "1"], ["--router-tool", GW]):
            self.assertIsNone(LS.parse_args(bad), bad)

    def test_refuse_ports(self):
        self.assertEqual(LS.refuse_ports("drop", True, True, "block"), "")
        self.assertEqual(LS.refuse_ports("block", True, True, "allow"), "")
        self.assertIn("not drop / block", LS.refuse_ports("public", True, True, "block"))
        self.assertIn("unknown", LS.refuse_ports(None, True, True, "block"))
        self.assertIn("old ruleset", LS.refuse_ports("drop", False, True, "block"))
        self.assertIn(LS.RESTORE_UNIT, LS.refuse_ports("drop", True, False, "block"))
        self.assertIn("not readable", LS.refuse_ports("drop", True, True, None))

    def test_parse_ports_and_risks(self):
        got = LS.parse_ports(PORTS)
        gw = got[GW]
        self.assertEqual([(o["proto"], o["port"]) for o in gw["open"]],
                         [("tcp", 53), ("tcp", 80), ("udp", 1900)])
        self.assertEqual(gw["maybe"], 1)
        self.assertEqual(gw["os"], "Linux 4.X (91%)")
        self.assertNotIn(TV_MAC.upper(), json.dumps(got))
        self.assertIn("<mac>", gw["open"][1]["product"])
        self.assertEqual([o["service"] for o in got[TV]["open"]], ["telnet", "https"])
        r = LS.risks(gw)
        self.assertEqual([x[0] for x in r], ["high", "medium"])
        self.assertEqual(r[0][1], "udp 1900")
        self.assertEqual(r[1][1], "tcp 80")                    # http, no https
        tv = LS.risks(got[TV])
        self.assertEqual([(x[0], x[1]) for x in tv], [("high", "tcp 2323")])   # by name

    def test_ports_report_diff(self):
        got = LS.parse_ports(PORTS)
        macs = {GW: GW_MAC, TV: TV_MAC}
        makers = {GW: "ICANN, IANA Department", TV: "Some Maker"}
        lines, fix, keep = LS.ports_report(got, macs, KEY, GW, {}, "2026-11-29", makers)
        text = "\n".join(lines + fix)
        self.assertIn(f"{GW:<16} router  ICANN", text)
        self.assertEqual(text.count("first port scan of this device"), 2)
        self.assertIn("[high] 10.9.8.1 udp 1900: UPnP", text)
        self.assertIn("what to do: turn UPnP off", text)
        for mac in (GW_MAC, TV_MAC, GW_MAC.upper(), TV_MAC.upper()):
            self.assertNotIn(mac, text + json.dumps(keep))
        self.assertEqual(keep[LS.dev_id(KEY, GW_MAC)]["open"], ["tcp/53", "tcp/80", "udp/1900"])
        old = {LS.dev_id(KEY, GW_MAC): {"date": "2026-11-20", "open": ["tcp/22", "tcp/53"]},
               LS.dev_id(KEY, TV_MAC): {"date": "2026-11-20", "open": ["tcp/2323", "tcp/8443"]}}
        lines, _, _ = LS.ports_report(got, macs, KEY, GW, old, "2026-11-29", makers)
        text = "\n".join(lines)
        self.assertIn("since 2026-11-20: new open tcp/80 udp/1900 | closed tcp/22", text)
        self.assertIn("since 2026-11-20: no change", text)
        self.assertEqual(LS.collections_count(["  [high] x", "  [info] y", "         z"]),
                         {"high": 1, "medium": 0, "info": 1})

    def test_restore_unit_and_ruleset_match(self):
        with open(os.path.join(ROOT, "firewall", "lan-scan-restore.service")) as f:
            unit = f.read()
        self.assertIn(os.path.join(LS.VAR, LS.MARKER_NAME), unit)
        execs = [x for x in unit.splitlines() if x.startswith("ExecStart")]
        # one shell for all steps, no NoNewPrivileges: the shell runs as initrc_t and its
        # exec of nft is a transition to iptables_t, forbidden under NoNewPrivileges
        # (admin 84 for systemd's own exec, admin 94 AVC nnp_transition for the shell)
        self.assertEqual(len(execs), 1)
        self.assertTrue(execs[0].startswith("ExecStart=/bin/sh -c '"))
        body = unit[unit.index("ExecStart="):unit.index("\nProtectHome=yes")]
        for part in ('/usr/bin/systemctl stop "lan-scan-nmap-*.service"',
                     f"/usr/bin/systemctl stop {LS.TOOL_SLICE}", f"rm -f {LS.TOOL_OUT};",
                     '/usr/sbin/nft flush set inet hostfw "$$s"', "for s in lan_scan4 lan_scan_cg",
                     '"$$rc" -ge 126', "cannot run nft", "/usr/bin/mullvad lan set block"):
            self.assertIn(part, body)
        for line in ("After=mullvad-daemon.service hostfw.service", "WantedBy=multi-user.target"):
            self.assertIn(line, unit)
        self.assertNotIn("\nNoNewPrivileges=", unit)
        shell = body.replace("\\\n", " ")
        self.assertNotRegex(shell, r"(?<!\$)\$(?!\$)[a-z(]")     # every shell $ doubled for systemd
        with open(os.path.join(ROOT, "firewall", "hostfw.nft")) as f:
            nft = f.read()
        self.assertIn("socket cgroupv2 level 2 @lan_scan_cg ip daddr @lan_scan4 goto "
                      'allow_out_lan_scan comment "out_lan_scan"', nft)
        out = nft[nft.index("chain output {"):nft.index("chain forward {")]
        self.assertLess(out.index("@lan_scan_cg"), out.index("th dport { 53, 853 }"))
        self.assertIn('log prefix "HFW-OUT-LAN-SCAN: "', nft)
        self.assertIn(f'"{LS.SCAN_PREFIX}*.service"', unit)      # restore_unit_ok's test

    def test_summary_for_sectop(self):
        got = LS.parse_ports(PORTS)
        macs = {GW: GW_MAC, TV: TV_MAC}
        makers = {GW: "ICANN, IANA Department", TV: "Some Maker"}
        old = {LS.dev_id(KEY, GW_MAC): {"date": "2026-11-20", "open": ["tcp/22", "tcp/53"]}}
        devs = LS.summary_entry(got, macs, makers, KEY, GW, old, 1000, "quick")
        gw = devs[0]
        self.assertEqual((gw["ip"], gw["role"], gw["os"]), (GW, "router", "Linux 4.X (91%)"))
        self.assertEqual(gw["new"], ["tcp/80", "udp/1900"])
        self.assertEqual(gw["closed"], ["tcp/22"])
        self.assertEqual(gw["open"][0], ["tcp", 53, "domain", "dnsmasq"])
        self.assertEqual(gw["risks"][0][:2], ["high", "udp 1900"])
        self.assertIsNone(devs[1]["new"])
        self.assertNotIn(TV_MAC.upper(), json.dumps(devs))
        self.assertEqual(LS.router_tag(GW_MAC.upper()), LS.router_tag(GW_MAC))
        self.assertEqual(len(LS.router_tag(GW_MAC)), 16)
        # sectop's modules/lan router_tag() pins the same value (tests/test_lan.py TAG_A)
        mac_a = ":".join(["02", "00", "00", "00", "00", "01"])      # sectop's test MAC_A
        self.assertEqual(LS.router_tag(mac_a), "02572c2e8f186b74")
        if os.geteuid() != 0:
            return
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d))
        path = os.path.join(d, "share", "summary.json")
        old_umask = os.umask(0o077)
        try:
            how = LS.share_summary("aaaa1111", "t1", "10.9.8.0/24", GW, devs, 1000, path,
                                   group="no-such-group-x")
            self.assertEqual(how, "600 root:root")
            # a scan of one device later keeps the other device
            one = [dict(devs[0], when=2000)]
            LS.share_summary("aaaa1111", "t1", "10.9.8.0/24", GW, one, 2000, path,
                             group="root")
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o640)
            self.assertEqual(os.stat(os.path.dirname(path)).st_mode & 0o777, 0o755)
            with open(path) as f:
                net = json.load(f)["networks"]["aaaa1111"]
            self.assertEqual([(x["ip"], x["when"]) for x in net["devices"]],
                             [(GW, 2000), (TV, 1000)])
            self.assertEqual(net["when"], 2000)
            for i in range(LS.SHARE_NETS + 2):            # oldest networks dropped
                LS.share_summary(f"n{i:07d}", "t", "10.9.8.0/24", GW, one, 3000 + i, path,
                                 group="root")
            with open(path) as f:
                nets = json.load(f)["networks"]
            self.assertEqual(len(nets), LS.SHARE_NETS)
            self.assertNotIn("aaaa1111", nets)
        finally:
            os.umask(old_umask)

    def test_tool_lines(self):
        text = "\n".join([
            json.dumps({"line": "https certificate: not trusted, sha256 0123456789abcdef..."}),
            json.dumps({"line": f"router {GW_MAC} serial 000000000000001"}),
            json.dumps({"line": "token Ab3dEf6hIj9kLm2nOp5qRs8t end"}),
            json.dumps({"line": "names AVeryLongElementNameWithoutDigits ok"}),
            json.dumps({"line": "x", "extra": "XVALUEX"}),
            json.dumps({"line": 5}),
            "not json", json.dumps(["list"]),
            json.dumps({"line": "esc \x1b[31m red"}),
        ] + [json.dumps({"line": f"n{i}"}) for i in range(50)])
        lines = LS.tool_lines(text)
        joined = "\n".join(lines)
        self.assertEqual(len(lines), 40, joined)                 # 40 text lines shown
        self.assertIn("sha256 0123456789abcdef...", joined)       # 16 hex: kept
        self.assertIn("router <mac> serial <n>", joined)
        self.assertNotIn(GW_MAC, joined)
        self.assertIn("token <long> end", joined)
        self.assertIn("AVeryLongElementNameWithoutDigits", joined)
        self.assertNotIn("XVALUEX", joined)                       # other keys: line dropped
        self.assertNotIn("\x1b", joined)
        self.assertEqual(LS.tool_lines(json.dumps({"line": "a" * 400}))[0], "  " + "a" * 160)

    def test_tool_lines_skip_device_records(self):
        recs = [json.dumps({"device": {"ip": PHONE, "mac": "02:00:00:00:00:0%d" % i,
                                       "name": "p", "link": "5GHz", "net": "A"}})
                for i in range(50)]
        text = "\n".join(recs + [json.dumps({"line": "after"})])
        self.assertEqual(LS.tool_lines(text), ["  after"])        # records not counted
        self.assertEqual(LS.other_lines(text)[0], 0)              # nor "other output"

    def test_tool_devices(self):
        net = "10.9.8.0/24"
        good = {"ip": PHONE, "mac": (DOC + "21").upper(), "name": "\u0647\u0627\u062a\u0641",
                "link": "5GHz", "net": "A"}
        bad = [dict(good, ip="10.9.9.40"),                 # not this network
               dict(good, ip="x"), dict(good, mac="02:aa:bb"),
               dict(good, mac=":".join(["01", "00", "5e", "00", "00", "01"])),   # multicast
               dict(good, mac="00:00:00:00:00:00"),
               dict(good, name="a" * 33), dict(good, name="a\u202eb"),
               dict(good, name="a\x1bb"), dict(good, link="5G"), dict(good, net="AB"),
               dict(good, extra="x"), dict(good, name=5)]
        lines = [json.dumps({"device": good})]
        lines += [json.dumps({"device": b}) for b in bad]
        lines += [json.dumps({"device": dict(good, ip=TV)}),          # same MAC again
                  json.dumps({"counts": {"active": 2, "remembered": 126}}),
                  json.dumps({"counts": {"active": -1, "remembered": 0}}),
                  json.dumps({"device": "x"}), json.dumps({"line": "a"}), "junk"]
        devs, counts, dropped = LS.tool_devices("\n".join(lines), net)
        self.assertEqual(devs, [{"ip": PHONE, "mac": DOC + "21",
                                 "name": "\u0647\u0627\u062a\u0641", "link": "5GHz", "net": "A"}])
        self.assertEqual(counts, {"active": 2, "remembered": 126})
        self.assertEqual(dropped, len(bad) + 2)
        self.assertEqual(LS.tool_devices(json.dumps({"device": good}), None)[0], [])
        many = "\n".join(json.dumps({"device": dict(good, mac="02:00:00:00:%02x:%02x" % (i // 256, i % 256))})
                         for i in range(LS.TOOL_DEVICES + 5))
        devs, counts, dropped = LS.tool_devices(many, net)
        self.assertEqual((len(devs), counts, dropped), (LS.TOOL_DEVICES, None, 5))

    def test_share_router(self):
        if os.geteuid() != 0:
            return
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d))
        path = os.path.join(d, "share", "router-devices.json")
        devs = [{"ip": TV, "mac": TV_MAC, "name": "tv", "link": "2.4GHz", "net": "A"},
                {"ip": PHONE, "mac": RND_MAC, "name": "p", "link": "5GHz", "net": "B"}]
        old_umask = os.umask(0o077)
        try:
            how = LS.share_router("aaaa1111", "t1", "10.9.8.0/24", GW, devs,
                                  {"active": 2, "remembered": 9}, 1000, path, group="root")
            self.assertEqual(how, "640 root:root")
            with open(path) as f:
                net = json.load(f)["networks"]["aaaa1111"]
            self.assertEqual([x["ip"] for x in net["devices"]], [PHONE, TV])   # address order
            self.assertEqual((net["active"], net["remembered"], net["when"], net["router_tag"]),
                             (2, 9, 1000, "t1"))
            # a later run replaces the network's list (a snapshot), counts may be missing
            LS.share_router("aaaa1111", "t1", "10.9.8.0/24", GW, devs[:1], None, 2000, path,
                            group="root")
            with open(path) as f:
                net = json.load(f)["networks"]["aaaa1111"]
            self.assertEqual(([x["ip"] for x in net["devices"]], net["remembered"]), ([TV], None))
        finally:
            os.umask(old_umask)

    def test_other_lines(self):
        text = "\n".join([json.dumps({"line": "ok"}), "",
                          f"Traceback: {GW_MAC} token Ab3dEf6hIj9kLm2nOp5qRs8t",
                          json.dumps({"line": "x", "more": 1}), "\x1b[31mred"])
        n, lines = LS.other_lines(text)
        self.assertEqual(n, 3)
        joined = "\n".join(lines)
        self.assertIn("Traceback: <mac> token <long>", joined)
        self.assertNotIn(GW_MAC, joined)
        self.assertNotIn("\x1b", joined)
        self.assertEqual(LS.other_lines("\n".join(["e"] * 9))[0], 9)
        self.assertEqual(len(LS.other_lines("\n".join(["e"] * 9))[1]), 5)

    def test_unit_problem(self):
        good = unit_props_text(LS.UNIT_DIR + LS.TOOL_UNIT)
        p = LS.parse_show(good)
        self.assertEqual(p["CapabilityBoundingSet"], "")
        self.assertEqual(LS.unit_problem(p, GW), "")
        bad = [({"LoadState": "not-found"}, "is not installed"),
               ({"FragmentPath": "/run/systemd/transient/" + LS.TOOL_UNIT}, "not in /etc"),
               ({"FragmentPath": LS.UNIT_DIR + "../x.service"}, "not in /etc"),
               ({"DropInPaths": "/etc/systemd/system/x.service.d/a.conf"}, "drop-in"),
               ({"Slice": "system.slice"}, "Slice is system.slice"),
               ({"Type": "simple"}, "not oneshot"),
               ({"User": ""}, "runs as root"), ({"User": "root"}, "runs as root"),
               ({"User": "0"}, "runs as root"),
               ({"NoNewPrivileges": "no"}, "NoNewPrivileges"),
               ({"CapabilityBoundingSet": "cap_net_raw"}, "CapabilityBoundingSet"),
               ({"AmbientCapabilities": "cap_net_raw"}, "AmbientCapabilities"),
               ({"ProtectSystem": "full"}, "ProtectSystem"),
               ({"IPAddressDeny": ""}, "IPAddressDeny"),
               ({"IPAddressDeny": "10.0.0.0/8"}, "IPAddressDeny"),
               ({"IPAddressAllow": ""}, "IPAddressAllow"),
               ({"IPAddressAllow": f"{GW}/32 {TV}/32"}, "IPAddressAllow"),
               ({"IPAddressAllow": "10.9.8.0/24"}, "IPAddressAllow"),
               ({"IPAddressAllow": "x"}, "IPAddressAllow")]
        for change, why in bad:
            with self.subTest(change=change):
                self.assertIn(why, LS.unit_problem({**p, **change}, GW))
        p2 = {k: v for k, v in p.items() if k != "CapabilityBoundingSet"}
        self.assertIn("CapabilityBoundingSet", LS.unit_problem(p2, GW))   # missing = refused
        self.assertEqual(LS.unit_problem({**p, "User": "", "DynamicUser": "yes"}, GW), "")
        self.assertEqual(LS.unit_problem({**p, "IPAddressAllow": GW}, GW), "")
        self.assertIn("is not installed", LS.unit_problem({}, GW))

    def test_unit_file_problem(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        me = os.getuid()
        f = os.path.join(d, "u.service")
        with open(f, "w") as fh:
            fh.write("[Service]\n")
        os.chmod(f, 0o644)
        self.assertEqual(LS.unit_file_problem(f, me), "")
        self.assertIn("not owned by root", LS.unit_file_problem(f, me + 1))
        os.chmod(f, 0o664)
        self.assertIn("writable", LS.unit_file_problem(f, me))
        os.chmod(f, 0o644)
        link = os.path.join(d, "l.service")
        os.symlink(f, link)
        self.assertIn("not a regular file", LS.unit_file_problem(link, me))
        self.assertIn("No such file", LS.unit_file_problem(os.path.join(d, "none"), me))


def unit_props_text(frag):
    """systemctl show of a well-made local tool unit (made-up user name)."""
    return ("LoadState=loaded\n"
            f"FragmentPath={frag}\n"
            "DropInPaths=/usr/lib/systemd/system/service.d/10-timeout-abort.conf\n"
            f"Slice={LS.TOOL_SLICE}\nType=oneshot\nUser=tooluser\nDynamicUser=no\n"
            "NoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n"
            "ProtectSystem=strict\nIPAddressDeny=0.0.0.0/0 ::/0\n"
            f"IPAddressAllow={GW}/32\n")


class PortsMainTest(unittest.TestCase):
    """The whole --ports run as root with fakes (nmap, nft, mullvad, systemd-run,
    systemctl, firewall-cmd), a fake network and a fake cgroup tree."""

    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("root only (CI: the root run)")
        self.d = d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d))
        self.log = os.path.join(d, "calls")
        lan = os.path.join(d, "lan")
        with open(lan, "w") as f:
            f.write("block\n")
        disc = SCAN.replace("\u00e9", "")
        ports = PORTS
        L = self.log
        tools = {
            "nmap": f"echo \"nmap $*\" >> {L}\n"
                    "case \" $* \" in *' -oX - '*) ;; *) exit 9;; esac\n"
                    "case \" $* \" in *' -sn '*) printf '%s' '" + disc + "';;\n"
                    "  *) printf '%s' '" + ports + "';; esac\n",
            "nft": f"echo \"nft $*\" >> {L}\n"
                   f"[ \"$1\" = -f ] && cat >> {L}\n"
                   "echo 'chain enforce { reject }'\n",
            "mullvad": f"echo \"mullvad $*\" >> {L}\n"
                       "case \"$1 $2\" in\n"
                       "  'status ') echo 'Connected to relay';;\n"
                       f"  'lan get') echo \"Local network sharing setting: $(cat {lan})\";;\n"
                       f"  'lan set') [ -e {d}/fail-block ] && [ \"$3\" = block ] || "
                       f"echo \"$3\" > {lan};;\n"
                       "esac\n",
            "systemd-run": f"echo \"systemd-run $*\" >> {L}\n"
                           "case \" $* \" in *' -- '*) ;; *) exit 0;; esac\n"
                           "unit=; while [ \"$1\" != -- ]; do case $1 in --unit=*) "
                           "unit=${1#--unit=};; esac; shift; done; shift\n"
                           f"mkdir -p {d}/cg/system.slice/$unit.service\n"
                           "exec \"$@\"\n",
            "systemctl": f"echo \"systemctl $*\" >> {L}\n"
                         "[ \"$1\" = is-enabled ] && echo enabled\nexit 0\n",
            "firewall-cmd": "echo drop\n",
        }
        for name, body in tools.items():
            path = os.path.join(d, name)
            with open(path, "w") as f:
                f.write("#!/bin/sh\n" + body)
            os.chmod(path, 0o755)
        for name, text in (("route", ROUTES), ("arp", ARP), ("services", SERVICES),
                           ("unit", "[Service]\nExecStart=/bin/sh -c '/usr/bin/systemctl "
                                    "stop \"lan-scan-nmap-*.service\"'\n")):
            with open(os.path.join(d, name), "w") as f:
                f.write(text)
        self.lan = lan
        keys = ("ROUTE", "ARP", "NMAP", "NFT", "MULLVAD", "ETC", "KEY", "KNOWN", "VAR", "ask",
                "SYSTEMD_RUN", "SYSTEMCTL", "FIREWALL_CMD", "NMAP_SERVICES", "CGROOT", "RUN_DIR",
                "RESTORE_UNIT_FILE", "PYTHON", "SHARE", "TOOL_OUT_DIR", "TOOL_OUT", "UNIT_DIR",
                "ROUTER_SHARE")
        old = {k: getattr(LS, k) for k in keys}
        self.addCleanup(lambda: [setattr(LS, k, v) for k, v in old.items()])
        LS.ROUTE, LS.ARP = os.path.join(d, "route"), os.path.join(d, "arp")
        for k, n in (("NMAP", "nmap"), ("NFT", "nft"), ("MULLVAD", "mullvad"),
                     ("SYSTEMD_RUN", "systemd-run"), ("SYSTEMCTL", "systemctl"),
                     ("FIREWALL_CMD", "firewall-cmd"), ("NMAP_SERVICES", "services"),
                     ("RESTORE_UNIT_FILE", "unit")):
            setattr(LS, k, os.path.join(d, n))
        LS.ETC = os.path.join(d, "etc")
        LS.KEY, LS.KNOWN, LS.VAR = LS.ETC + "/k", LS.ETC + "/known", os.path.join(d, "var")
        LS.CGROOT, LS.RUN_DIR = os.path.join(d, "cg"), os.path.join(d, "run")
        LS.TOOL_OUT_DIR = os.path.join(LS.RUN_DIR, "tool")
        LS.TOOL_OUT = os.path.join(LS.TOOL_OUT_DIR, "out.jsonl")
        LS.UNIT_DIR = os.path.join(d, "units") + "/"
        LS.SHARE = os.path.join(d, "share", "summary.json")
        LS.ROUTER_SHARE = os.path.join(d, "share", "router-devices.json")
        LS.PYTHON = sys.executable
        os.makedirs(LS.CGROOT)

    def run_main(self, args, answers):
        it = iter(answers)
        LS.ask = lambda choices=("1", "2", "0"): next(it)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            rc = LS.main(args)
        return rc, out.getvalue()

    def calls(self):
        with open(self.log) as f:
            return f.read()

    def test_quick_scan_opens_and_closes(self):
        rc, text = self.run_main(["--ports"], ["1", "1"])
        self.assertEqual(rc, 0, text)
        calls = self.calls()
        # order: marker + safety timer before the change, allow, window, nmap, close
        i_safety = calls.index("systemd-run --quiet --unit=lan-scan-safety")
        i_allow = calls.index("mullvad lan set allow")
        i_cg = calls.index('add element inet hostfw lan_scan_cg { "system.slice/lan-scan-')
        i_nmap = calls.index("\nnmap --privileged -sS -sU -p T:22,23,80,443,9999,U:53,161,1900")
        i_flush = calls.index("nft flush set inet hostfw lan_scan4")
        i_block = calls.index("mullvad lan set block")
        self.assertTrue(i_safety < i_allow < i_cg < i_nmap < i_flush < i_block, calls)
        self.assertIn(f"add element inet hostfw lan_scan4 {{ {GW} timeout 15m, {PHONE} timeout 15m, "
                      f"{TV} timeout 15m }}", calls)
        self.assertIn("--send-ip", calls)
        self.assertIn("systemctl stop lan-scan-safety.timer", calls)
        with open(self.lan) as f:
            self.assertEqual(f.read().strip(), "block")
        self.assertFalse(os.path.exists(LS.marker_path()))
        self.assertFalse(os.path.exists(os.path.join(LS.RUN_DIR, "lan-scan.active")))
        with open(os.path.join(LS.RUN_DIR, "lan-scan.last")) as f:
            last = json.loads(f.read())
        self.assertEqual(sorted(last), ["end", "kind", "start"])
        self.assertEqual(os.stat(os.path.join(LS.RUN_DIR, "lan-scan.last")).st_mode & 0o777, 0o644)
        self.assertIn("Mullvad: local network sharing back to block", text)
        self.assertIn("[high] 10.9.8.1 udp 1900", text)
        self.assertIn("risky: 2 high | 1 medium | 0 info", text)
        for mac in (GW_MAC, TV_MAC, RND_MAC, GW_MAC.upper(), TV_MAC.upper()):
            self.assertNotIn(mac, text)
        [netdir] = [n for n in os.listdir(LS.VAR) if os.path.isdir(os.path.join(LS.VAR, n))]
        files = os.listdir(os.path.join(LS.VAR, netdir))
        self.assertIn("ports.json", files)
        for n in files:
            self.assertEqual(os.stat(os.path.join(LS.VAR, netdir, n)).st_mode & 0o077, 0, n)
        # for sectop: summary next to the results, no MAC, dirs 0755 under umask 077
        with open(LS.SHARE) as f:
            share = f.read()
        for mac in (GW_MAC, TV_MAC, RND_MAC, GW_MAC.upper(), TV_MAC.upper()):
            self.assertNotIn(mac, share)
        nets = json.loads(share)["networks"]
        [entry] = nets.values()
        self.assertEqual(entry["router_tag"], LS.router_tag(GW_MAC))
        self.assertEqual(entry["gw"], GW)
        self.assertEqual([x["ip"] for x in entry["devices"]], [GW, TV])
        self.assertIsNone(entry["devices"][0]["new"])               # first port scan
        self.assertEqual(os.stat(os.path.dirname(LS.SHARE)).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(LS.RUN_DIR).st_mode & 0o777, 0o755)
        self.assertIn("for sectop (ports box)", text)
        # second run: no change since the first
        rc, text = self.run_main(["--ports", GW], ["1"])
        self.assertEqual(rc, 0, text)
        self.assertIn("no change", text)

    def test_this_time_only_and_stop(self):
        rc, text = self.run_main(["--ports"], ["2", "0"])
        self.assertEqual(rc, 1, text)
        self.assertIn("stopped: nothing scanned, nothing changed", text)
        self.assertNotIn("mullvad lan set", self.calls())
        self.assertFalse(os.path.exists(LS.VAR) and os.listdir(LS.VAR))
        rc, text = self.run_main(["--ports"], ["2", "1"])
        self.assertEqual(rc, 0, text)
        self.assertIn("this time only: nothing kept", text)
        self.assertFalse(os.path.exists(LS.KNOWN))
        self.assertFalse(os.path.exists(LS.SHARE))                  # nothing for sectop either
        self.assertEqual([n for n in os.listdir(LS.VAR) if n != LS.MARKER_NAME], [])

    def test_old_restore_unit_refused(self):
        """An installed lan-scan-restore.service that stops the old scopes only: no port
        scan until hostfw.sh install put the new one there."""
        with open(LS.RESTORE_UNIT_FILE, "w") as f:
            f.write("ExecStart=/bin/sh -c '/usr/bin/systemctl stop \"lan-scan-*.scope\"'\n")
        rc, text = self.run_main(["--ports"], [])
        self.assertEqual(rc, 1, text)
        self.assertIn("or is an older version (sudo firewall/hostfw.sh install)", text)
        self.assertNotIn("mullvad lan set", self.calls())

    def test_refusals(self):
        with open(LS.FIREWALL_CMD, "w") as f:
            f.write("#!/bin/sh\necho public\n")
        rc, text = self.run_main(["--ports"], [])
        self.assertEqual(rc, 1)
        self.assertIn("zone is public", text)
        rc, text = self.run_main(["--ports", "192.0.2.9"], [])
        self.assertEqual(rc, 1)
        self.assertNotIn("mullvad lan set", self.calls())

    def fake_unit(self, props=None, out=None, fail=False):
        """systemctl with the local unit: show (props), the slice's cgroup on its start,
        the unit's output file on its start (as systemd: root, the umask's mode)."""
        os.makedirs(LS.UNIT_DIR, exist_ok=True)
        frag = LS.UNIT_DIR + LS.TOOL_UNIT
        with open(frag, "w") as f:
            f.write("[Service]\n")
        os.chmod(frag, 0o644)
        with open(os.path.join(self.d, "props"), "w") as f:
            f.write(unit_props_text(frag) if props is None else props)
        with open(os.path.join(self.d, "out"), "w") as f:
            f.write(out or "")
        with open(LS.SYSTEMCTL, "w") as f:
            f.write(f"#!/bin/sh\necho \"systemctl $*\" >> {self.log}\n"
                    "case \"$1 $2\" in\n"
                    "  is-enabled*) echo enabled;;\n"
                    f"  'show {LS.TOOL_UNIT}') cat {self.d}/props;;\n"
                    f"  'start {LS.TOOL_SLICE}') mkdir -p {LS.CGROOT}/{LS.TOOL_CG};;\n"
                    f"  'start {LS.TOOL_UNIT}') cat {self.d}/out > {LS.TOOL_OUT}\n"
                    + ("    echo \"Job for x failed: 00:00:5e:00:53:01\" >&2; exit 1;;\n" if fail
                       else "    ;;\n")
                    + "esac\nexit 0\n")
        os.chmod(LS.SYSTEMCTL, 0o755)

    def test_router_tool_opens_and_closes(self):
        self.fake_unit(out="\n".join([
            json.dumps({"line": "https certificate: pinned"}),
            json.dumps({"line": "answer 200, serial 123456789"}),
            json.dumps({"line": "x", "more": 1}),
            json.dumps({"device": {"ip": TV, "mac": TV_MAC.upper(), "name": "tv",
                                   "link": "2.4GHz", "net": "A"}}),
            json.dumps({"device": {"ip": "192.0.2.1", "mac": DOC + "09", "name": "x",
                                   "link": "lan", "net": ""}}),
            json.dumps({"counts": {"active": 1, "remembered": 7}}),
            f"Traceback: {GW_MAC}"]) + "\n")
        rc, text = self.run_main(["--router-tool"], ["1", "1"])
        self.assertEqual(rc, 0, text)
        self.assertIn("device records: 1 kept for sectop, 7 remembered (not active, not "
                      "listed); 1 dropped", text)
        self.assertNotIn(TV_MAC, text.lower())
        with open(LS.ROUTER_SHARE) as f:
            [net] = json.load(f)["networks"].values()
        self.assertEqual(net["devices"], [{"ip": TV, "mac": TV_MAC, "name": "tv",
                                           "link": "2.4GHz", "net": "A"}])
        self.assertEqual((net["gw"], net["subnet"], net["router_tag"]),
                         (GW, "10.9.8.0/24", LS.router_tag(GW_MAC)))
        try:
            __import__("grp").getgrnam(LS.SHARE_GROUP)
            want = 0o640
        except KeyError:
            want = 0o600                                   # no sectop here: root only
        self.assertEqual(os.stat(LS.ROUTER_SHARE).st_mode & 0o777, want)
        calls = self.calls()
        i_safety = calls.index("systemd-run --quiet --unit=lan-scan-safety")
        i_allow = calls.index("mullvad lan set allow")
        i_slice = calls.index(f"systemctl start {LS.TOOL_SLICE}")
        i_cg = calls.index(f'add element inet hostfw lan_scan_cg {{ "{LS.TOOL_CG}" timeout 2m }}')
        i_unit = calls.index(f"systemctl start {LS.TOOL_UNIT}")
        i_stop = calls.index(f"systemctl stop {LS.TOOL_SLICE}")
        i_flush = calls.index("nft flush set inet hostfw lan_scan_cg")
        i_block = calls.index("mullvad lan set block")
        self.assertTrue(i_safety < i_allow < i_slice < i_cg < i_unit < i_stop < i_flush < i_block,
                        calls)
        self.assertIn(f"add element inet hostfw lan_scan4 {{ {GW} timeout 2m }}", calls)
        self.assertNotIn("nmap -sS", calls)
        self.assertNotIn("setpriv", calls)
        self.assertIn("https certificate: pinned", text)
        self.assertIn("answer 200, serial <n>", text)
        self.assertNotIn("123456789", text)
        self.assertIn("== the router tool (2 line(s))", text)
        self.assertIn("other output: 2 line(s)", text)
        self.assertIn("tool: Traceback: <mac>", text)
        for mac in (GW_MAC, GW_MAC.upper()):
            self.assertNotIn(mac, text)
        self.assertFalse(os.path.exists(LS.TOOL_OUT))                   # read, then removed
        self.assertEqual(os.stat(LS.TOOL_OUT_DIR).st_mode & 0o777, 0o700)
        with open(self.lan) as f:
            self.assertEqual(f.read().strip(), "block")
        self.assertFalse(os.path.exists(LS.marker_path()))
        with open(os.path.join(LS.RUN_DIR, "lan-scan.last")) as f:
            self.assertEqual(json.loads(f.read())["kind"], "router")
        [netdir] = [n for n in os.listdir(LS.VAR) if os.path.isdir(os.path.join(LS.VAR, n))]
        [rep] = [n for n in os.listdir(os.path.join(LS.VAR, netdir)) if n.endswith("-router-tool.txt")]
        self.assertEqual(os.stat(os.path.join(LS.VAR, netdir, rep)).st_mode & 0o077, 0)
        # this time only: refused (nothing to keep the report in), nothing changed
        os.unlink(LS.KNOWN)
        rc, text = self.run_main(["--router-tool"], ["2"])
        self.assertEqual(rc, 1, text)
        self.assertIn("needs a remembered network", text)

    def test_router_tool_fails(self):
        self.fake_unit(out=json.dumps({"line": "stop: login refused (code 108006)"}) + "\n",
                       fail=True)
        rc, text = self.run_main(["--router-tool"], ["1", "1"])
        self.assertEqual(rc, 2, text)
        self.assertFalse(os.path.exists(LS.ROUTER_SHARE))            # nothing on a failure
        self.assertIn("stop: login refused (code 108006)", text)
        self.assertIn("systemctl: Job for x failed: <mac>", text)
        self.assertIn("STOP: router tool exit 1", text)
        self.assertIn(f"systemctl stop {LS.TOOL_SLICE}", self.calls())
        with open(self.lan) as f:
            self.assertEqual(f.read().strip(), "block")
        self.assertFalse(os.path.exists(LS.TOOL_OUT))

    def test_router_tool_output_not_root_only(self):
        self.fake_unit(out=json.dumps({"line": "a device"}) + "\n")
        with open(LS.SYSTEMCTL) as f:
            body = f.read()
        with open(LS.SYSTEMCTL, "w") as f:
            f.write(body.replace(f"> {LS.TOOL_OUT}\n", f"> {LS.TOOL_OUT}; chmod 644 {LS.TOOL_OUT}\n"))
        rc, text = self.run_main(["--router-tool"], ["1", "1"])
        self.assertEqual(rc, 2, text)
        self.assertIn("STOP: the tool's output not read (the unit needs UMask=0077)", text)
        self.assertNotIn("a device", text)
        self.assertIn("== the router tool (0 line(s))", text)
        self.assertFalse(os.path.exists(LS.TOOL_OUT))

    def test_router_tool_unit_refused(self):
        for props, why in (("LoadState=not-found\n", "is not installed"),
                           (None, "IPAddressAllow must be the router")):
            with self.subTest(why=why):
                self.fake_unit(props=props)
                if props is None:
                    p = os.path.join(self.d, "props")
                    with open(p) as f:
                        t = f.read()
                    with open(p, "w") as f:
                        f.write(t.replace(f"IPAddressAllow={GW}/32", "IPAddressAllow=0.0.0.0/0"))
                rc, text = self.run_main(["--router-tool"], ["1"])
                self.assertEqual(rc, 2, text)
                self.assertIn(why, text)
                self.assertNotIn("mullvad lan set", self.calls())
                self.assertNotIn(f"start {LS.TOOL_UNIT}", self.calls())
        self.fake_unit()
        os.chmod(LS.UNIT_DIR + LS.TOOL_UNIT, 0o666)
        rc, text = self.run_main(["--router-tool"], ["1"])
        self.assertEqual(rc, 2, text)
        self.assertIn("writable by group / others", text)

    def test_restore_stops_the_slice(self):
        private = os.path.join(LS.RUN_DIR, "tool")
        os.makedirs(private)
        with open(LS.TOOL_OUT, "w") as f:
            f.write("left behind\n")
        rc, text = self.run_main(["--restore"], [])
        self.assertEqual(rc, 0, text)
        self.assertIn(f"systemctl stop {LS.TOOL_SLICE}", self.calls())
        self.assertFalse(os.path.exists(LS.TOOL_OUT))

    def test_block_fails_is_reported(self):
        flag = os.path.join(self.d, "fail-block")
        open(flag, "w").close()
        sleep = LS.time.sleep
        LS.time.sleep = lambda s: None
        self.addCleanup(setattr, LS.time, "sleep", sleep)
        rc, text = self.run_main(["--ports"], ["1", "1"])
        self.assertEqual(rc, 2, text)
        self.assertIn("NOT back to block", text)
        self.assertTrue(os.path.exists(LS.marker_path()))         # boot unit retries
        os.unlink(flag)
        rc, text = self.run_main(["--restore"], [])
        self.assertEqual(rc, 0, text)
        self.assertFalse(os.path.exists(LS.marker_path()))


if __name__ == "__main__":
    sys.exit(unittest.main())

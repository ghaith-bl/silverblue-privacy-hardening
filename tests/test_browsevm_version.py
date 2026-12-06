#!/usr/bin/env python3
# tests for browsevm/browsevm-version.py (stdlib only, no network)
import gzip
import hashlib
import importlib.util
import os
import re
import tempfile
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "browsevm", "browsevm-version.py")
spec = importlib.util.spec_from_file_location("browsevm_version", PATH)
BV = importlib.util.module_from_spec(spec)
spec.loader.exec_module(BV)

INFO = ("built 1764000000 2025-11-24T10:00:00+03:00\n"
        "browser mullvad-browser-16.0.1-1.x86_64\n"
        "browser brave-browser-1.99.57-1.x86_64\n"
        "release 45\n")


def primary(pkgs):
    out = ['<?xml version="1.0" encoding="UTF-8"?>',
           '<metadata xmlns="http://linux.duke.edu/metadata/common" '
           'xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="%d">' % len(pkgs)]
    for name, arch, ver, rel in pkgs:
        out.append(f'<package type="rpm"><name>{name}</name><arch>{arch}</arch>'
                   f'<version epoch="0" ver="{ver}" rel="{rel}"/><summary>x</summary></package>')
    out.append("</metadata>")
    return "\n".join(out).encode()


def repomd(href, data, kind="sha256"):
    ck = hashlib.new(kind, data).hexdigest()
    return (f'<?xml version="1.0"?><repomd xmlns="http://linux.duke.edu/metadata/repo">'
            f'<data type="other"><location href="repodata/other.xml.gz"/>'
            f'<checksum type="sha256">00</checksum></data>'
            f'<data type="primary"><checksum type="{kind}">{ck}</checksum>'
            f'<location href="{href}"/></data></repomd>').encode()


class Fake:
    """fetch() stand-in: url -> bytes; every url asked is kept."""

    def __init__(self, pages):
        self.pages, self.asked = pages, []

    def __call__(self, url, limit):
        self.asked.append(url)
        if url not in self.pages:
            raise BV.CheckError(f"{url}: HTTP Error 404")
        data = self.pages[url]
        if len(data) > limit:
            raise BV.CheckError("too large")
        return data


def site(mullvad, brave, gz=True):
    """Both repositories: repo file, repomd, primary (gz or plain)."""
    pages = {}
    for (name, url), pkgs, base in (
            (BV.REPOS[0], mullvad, "https://repository.mullvad.net/rpm/stable/x86_64/"),
            (BV.REPOS[1], brave, "https://brave-browser-rpm-release.s3.brave.com/x86_64/")):
        pages[url] = (f"[{name}]\nname=x\nbaseurl={base.replace('x86_64', '$basearch')}\n"
                      "enabled=1\ngpgcheck=1\ngpgkey=https://example.invalid/key\n").encode()
        raw = primary(pkgs)
        href = "repodata/abc-primary.xml.gz" if gz else "repodata/abc-primary.xml"
        data = gzip.compress(raw) if gz else raw
        pages[base + "repodata/repomd.xml"] = repomd(href, data)
        pages[base + href] = data
    return pages


MULLVAD = [("mullvad-browser", "x86_64", "16.0.1", "1"), ("mullvad-vpn", "x86_64", "2026.1", "1"),
           ("mullvad-browser", "x86_64", "15.0.9", "1")]
BRAVE = [("brave-browser", "x86_64", "1.99.57", "1"), ("brave-browser", "aarch64", "9.0.0", "1"),
         ("brave-browser-beta", "x86_64", "2.0.0", "1"), ("brave-browser", "x86_64", "1.99.9", "1")]


class VercmpTest(unittest.TestCase):
    def test_rpm_cases(self):
        # rpm's own test cases (rpmvercmp.at), incl. tilde and caret
        cases = [("1.0", "1.0", 0), ("1.0", "2.0", -1), ("2.0", "1.0", 1), ("2.0.1", "2.0.1", 0),
                 ("2.0", "2.0.1", -1), ("2.0.1", "2.0", 1), ("2.0.1a", "2.0.1a", 0),
                 ("2.0.1a", "2.0.1", 1), ("2.0.1", "2.0.1a", -1), ("5.5p1", "5.5p1", 0),
                 ("5.5p1", "5.5p2", -1), ("5.5p2", "5.5p1", 1), ("5.5p10", "5.5p10", 0),
                 ("5.5p1", "5.5p10", -1), ("5.5p10", "5.5p1", 1), ("10xyz", "10.1xyz", -1),
                 ("10.1xyz", "10xyz", 1), ("xyz10", "xyz10", 0), ("xyz10", "xyz10.1", -1),
                 ("xyz10.1", "xyz10", 1), ("xyz.4", "xyz.4", 0), ("xyz.4", "8", -1),
                 ("8", "xyz.4", 1), ("xyz.4", "2", -1), ("2", "xyz.4", 1), ("5.5p2", "5.6p1", -1),
                 ("5.6p1", "5.5p2", 1), ("5.6p1", "6.5p1", -1), ("6.5p1", "5.6p1", 1),
                 ("6.0.rc1", "6.0", 1), ("6.0", "6.0.rc1", -1), ("10b2", "10a1", 1),
                 ("10a2", "10b2", -1), ("1.0aa", "1.0aa", 0), ("1.0a", "1.0aa", -1),
                 ("1.0aa", "1.0a", 1), ("10.0001", "10.0001", 0), ("10.0001", "10.1", 0),
                 ("10.1", "10.0001", 0), ("10.0001", "10.0039", -1), ("10.0039", "10.0001", 1),
                 ("4.999.9", "5.0", -1), ("5.0", "4.999.9", 1), ("20101121", "20101121", 0),
                 ("20101121", "20101122", -1), ("20101122", "20101121", 1), ("2_0", "2_0", 0),
                 ("2.0", "2_0", 0), ("2_0", "2.0", 0), ("a", "a", 0), ("a+", "a+", 0),
                 ("a+", "a_", 0), ("a_", "a+", 0), ("+a", "+a", 0), ("+a", "_a", 0),
                 ("_a", "+a", 0), ("+_", "+_", 0), ("_+", "+_", 0), ("_+", "_+", 0),
                 ("+", "_", 0), ("_", "+", 0), ("1.0~rc1", "1.0~rc1", 0),
                 ("1.0~rc1", "1.0", -1), ("1.0", "1.0~rc1", 1), ("1.0~rc1", "1.0~rc2", -1),
                 ("1.0~rc2", "1.0~rc1", 1), ("1.0~rc1~git123", "1.0~rc1~git123", 0),
                 ("1.0~rc1~git123", "1.0~rc1", -1), ("1.0~rc1", "1.0~rc1~git123", 1),
                 ("1.0^", "1.0^", 0), ("1.0^", "1.0", 1), ("1.0", "1.0^", -1),
                 ("1.0^git1", "1.0^git1", 0), ("1.0^git1", "1.0", 1), ("1.0", "1.0^git1", -1),
                 ("1.0^git1", "1.0^git2", -1), ("1.0^git2", "1.0^git1", 1),
                 ("1.0^git1", "1.01", -1), ("1.01", "1.0^git1", 1),
                 ("1.0^20160101", "1.0^20160101", 0), ("1.0^20160101", "1.0.1", -1),
                 ("1.0.1", "1.0^20160101", 1), ("1.0^20160101^git1", "1.0^20160101^git1", 0),
                 ("1.0^20160102", "1.0^20160101^git1", 1),
                 ("1.0^20160101^git1", "1.0^20160102", -1),
                 ("1.0~rc1^git1", "1.0~rc1^git1", 0), ("1.0~rc1^git1", "1.0~rc1", 1),
                 ("1.0~rc1", "1.0~rc1^git1", -1), ("1.0^git1~pre", "1.0^git1~pre", 0),
                 ("1.0^git1", "1.0^git1~pre", 1), ("1.0^git1~pre", "1.0^git1", -1),
                 ("1b.fc17", "1b.fc17", 0), ("1b.fc17", "1.fc17", -1), ("1.fc17", "1b.fc17", 1),
                 ("1g.fc17", "1g.fc17", 0), ("1g.fc17", "1.fc17", 1), ("1.fc17", "1g.fc17", -1)]
        for a, b, want in cases:
            self.assertEqual(BV.vercmp(a, b), want, (a, b))


class InfoTest(unittest.TestCase):
    def test_parse_info(self):
        self.assertEqual(BV.parse_info(INFO), {"mullvad-browser": ("16.0.1", "1"),
                                               "brave-browser": ("1.99.57", "1")})
        self.assertEqual(BV.parse_info("browser brave-browser-1.2-3\n"),
                         {"brave-browser": ("1.2", "3")})                  # no arch
        self.assertEqual(BV.parse_info("browser brave-browser-beta-1.2-3.x86_64\n"), {})
        self.assertEqual(BV.parse_info("browser brave-browser-1.2-$(x).x86_64\n"), {})
        self.assertEqual(BV.parse_info(""), {})

    def test_older(self):
        out = []
        self.assertEqual(BV.cmd_older(INFO, INFO.replace("16.0.1", "16.0.2"), out.append), 0)
        self.assertIn("mullvad-browser: 16.0.1-1 -> 16.0.2-1", out)
        out = []
        self.assertEqual(BV.cmd_older(INFO, INFO.replace("1.99.57", "1.98.99"), out.append), 1)
        self.assertIn("brave-browser: OLDER than before: 1.99.57-1 -> 1.98.99-1", out)
        out = []
        new = "browser mullvad-browser-16.0.1-1.x86_64\n"
        self.assertEqual(BV.cmd_older(INFO, new, out.append), 1)
        self.assertIn("brave-browser: 1.99.57-1 before, none now", out)
        self.assertEqual(BV.cmd_older("", INFO, out.append), 0)         # first build
        self.assertEqual(BV.cmd_older(INFO, "junk", out.append), 2)


class RepoTest(unittest.TestCase):
    def test_baseurl(self):
        self.assertEqual(BV.baseurl("[a]\nbaseurl=https://x.example/r/$basearch\n", "45"),
                         "https://x.example/r/x86_64/")
        self.assertEqual(BV.baseurl("[a]\nbaseurl = http://x.example/a https://y.example/"
                                    "$releasever/\n", "45"), "https://y.example/45/")
        for bad in ("[a]\nmetalink=https://x.example/m\n", "[a]\nbaseurl=http://x.example/\n",
                    "[a]\nbaseurl=https://x.example/$infra/\n"):
            with self.assertRaises(BV.CheckError):
                BV.baseurl(bad, "45")

    def test_primary_location(self):
        href, kind, ck = BV.primary_location(repomd("repodata/p.xml.gz", b"x"))
        self.assertEqual((href, kind, ck), ("repodata/p.xml.gz", "sha256",
                                            hashlib.sha256(b"x").hexdigest()))
        for bad in (repomd("/etc/p.xml.gz", b"x"), repomd("../p.xml.gz", b"x"),
                    repomd("https://e.example/p.xml.gz", b"x"), repomd("p.gz", b"x", "md5"),
                    b"<repomd/>", b"<<<"):
            with self.assertRaises(BV.CheckError):
                BV.primary_location(bad)

    def test_newest_in(self):
        self.assertEqual(BV.newest_in(primary(BRAVE), "brave-browser"), ("1.99.57", "1"))
        self.assertEqual(BV.newest_in(primary(MULLVAD), "mullvad-browser"), ("16.0.1", "1"))
        self.assertIsNone(BV.newest_in(primary(MULLVAD), "brave-browser"))
        with self.assertRaises(BV.CheckError):
            BV.newest_in(b"<metadata><package>", "x")

    def test_newest_same(self):
        f = Fake(site(MULLVAD, BRAVE))
        out = []
        self.assertEqual(BV.cmd_newest("45", INFO, f, out.append), 0)
        self.assertEqual(out, ["mullvad-browser: base 16.0.1-1, repository 16.0.1-1: same",
                               "brave-browser: base 1.99.57-1, repository 1.99.57-1: same"])
        self.assertEqual(len(f.asked), 6)
        self.assertTrue(all(u.startswith("https://") for u in f.asked))

    def test_newest_newer(self):
        out = []
        f = Fake(site(MULLVAD, BRAVE + [("brave-browser", "x86_64", "1.99.100", "1")], gz=False))
        self.assertEqual(BV.cmd_newest("45", INFO, f, out.append), 1)
        self.assertIn("brave-browser: base 1.99.57-1, repository 1.99.100-1: newer", out)
        out = []
        self.assertEqual(BV.cmd_newest("45", "", Fake(site(MULLVAD, BRAVE)), out.append), 1)
        self.assertIn("mullvad-browser: base none, repository 16.0.1-1: newer", out)

    def test_newest_failures(self):
        pages = site(MULLVAD, BRAVE)
        for url in list(pages):
            if url.endswith(".xml.gz") and "brave" in url:
                pages[url] = gzip.compress(primary(BRAVE + [("brave-browser", "x86_64",
                                                             "9.9.9", "1")]))
        out = []
        self.assertEqual(BV.cmd_newest("45", INFO, Fake(pages), out.append), 2)
        self.assertIn("checksum does not match", out[1])                  # swapped list
        del pages[BV.REPOS[0][1]]
        out = []
        self.assertEqual(BV.cmd_newest("45", INFO, Fake(pages), out.append), 2)
        self.assertIn("check failed", out[0])
        # one repository newer, the other failed: newer wins (the rebuild covers both)
        pages = site(MULLVAD + [("mullvad-browser", "x86_64", "16.5", "1")], BRAVE)
        del pages[BV.REPOS[1][1]]
        self.assertEqual(BV.cmd_newest("45", INFO, Fake(pages), out.append), 1)

    def test_unpack_limits(self):
        old = BV.UNPACKED_MAX
        self.addCleanup(setattr, BV, "UNPACKED_MAX", old)
        BV.UNPACKED_MAX = 1000
        with self.assertRaises(BV.CheckError):
            BV.unpack("p.xml.gz", gzip.compress(b"x" * 5000))           # gzip bomb
        self.assertEqual(BV.unpack("p.xml.gz", gzip.compress(b"x" * 10)), b"x" * 10)
        with self.assertRaises(BV.CheckError):
            BV.unpack("p.sqlite.bz2x", b"x")

    def test_zstd(self):
        """Mullvad's lists are zstd (host 2026-12-06): Python 3.14 reads them; before
        3.14 the check says why it cannot."""
        zstd = BV._zstd()
        if zstd is None:
            with self.assertRaises(BV.CheckError) as cm:
                BV.unpack("p.xml.zst", b"x")
            self.assertIn("needs Python 3.14", str(cm.exception))
            return
        raw = primary(MULLVAD)
        self.assertEqual(BV.unpack("r/p-primary.xml.zst", zstd.compress(raw)), raw)
        with self.assertRaises(BV.CheckError):
            BV.unpack("p.xml.zst", b"not zstd")
        old = BV.UNPACKED_MAX
        self.addCleanup(setattr, BV, "UNPACKED_MAX", old)
        BV.UNPACKED_MAX = 1000
        with self.assertRaises(BV.CheckError):
            BV.unpack("p.xml.zst", zstd.compress(b"x" * 5000))
        with self.assertRaises(BV.CheckError):
            BV.unpack("p.xml.gz", b"not gzip")

    def test_https_only(self):
        with self.assertRaises(BV.CheckError):
            BV.fetch("http://repository.mullvad.net/x", 10)
        h = BV._HttpsOnly()
        with self.assertRaises(BV.CheckError):
            h.redirect_request(None, None, 302, "Found", {}, "http://evil.example/x")


class WiringTest(unittest.TestCase):
    def test_same_urls_as_kickstart_and_script(self):
        with open(os.path.join(ROOT, "browsevm", "browsevm.ks")) as f:
            ks = f.read()
        with open(os.path.join(ROOT, "browsevm", "browsevm.sh")) as f:
            sh = f.read()
        for _, url in BV.REPOS:
            self.assertIn(f" {url} ", ks.replace("\n", " "))
            self.assertIn(f"={url}", sh)

    def test_runs_from_stdin_as_the_script_does(self):
        """browsevm.sh: python3 -I -B - <command> ... < browsevm-version.py (nobody needs
        no read access to the file)."""
        with open(PATH, "rb") as f:
            r = subprocess.run([sys.executable, "-I", "-B", "-", "older", INFO,
                                INFO.replace("16.0.1", "15.0")], stdin=f,
                               capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("OLDER than before", r.stdout)
        with open(PATH, "rb") as f:
            r = subprocess.run([sys.executable, "-I", "-B", "-", "newest", "x", INFO], stdin=f,
                               capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)
        self.assertIn("newest <fedora release>", r.stderr)

    def test_ascii_and_shebang(self):
        with open(PATH, "rb") as f:
            data = f.read()
        self.assertTrue(data.startswith(b"#!/usr/bin/python3 -IB\n"))
        self.assertFalse(re.search(rb"[^\x09\x0a\x20-\x7e]", data))


if __name__ == "__main__":
    unittest.main()


class AtomicBaseTest(unittest.TestCase):
    """browsevm.sh: a build writes $NEW only; the base changes in one rename after a good
    build. Power off / kill / lost network mid-build leaves the base as it was; the next
    build (under the lock) removes the build domain and $NEW that were left."""

    def setUp(self):
        with open(os.path.join(ROOT, "browsevm", "browsevm.sh")) as f:
            self.sh = f.read()

    def func(self, name):
        start = self.sh.index(f"\n{name}() ") + 1
        return self.sh[start:self.sh.index("\n}\n", start) + 3]

    def test_build_never_writes_the_base(self):
        build = self.func("cmd_build")
        self.assertIn('--disk "path=$NEW,', build)
        self.assertNotIn('--disk "path=$BASE', build)
        self.assertNotIn('mv -f "$BASE"', build)                 # only swap_in moves it
        lock = build.index("flock -n 8")
        for leftover in ('"${V[@]}" undefine "$BUILD"', 'rm -f "$NEW"'):
            self.assertLess(lock, build.index(leftover))         # cleanup under the lock
            self.assertLess(build.index(leftover), build.index("virt-install --connect"))
        self.assertLess(build.index("((keep)) && return 0"), build.index("swap_in 1"))
        update = self.func("cmd_update")
        self.assertIn("cmd_build --force --keep-new", update)
        self.assertNotIn("BASE.old", update)
        good = update.index("swap_in 0")
        self.assertLess(update.index("version_tool older"), good)
        self.assertLess(good, update.index('> "$INFO"'))

    def test_swap_in(self):
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d)
        script = ("chown() { :; }\nrestorecon() { :; }\n" + self.func("swap_in")
                  + f"BASE={d}/base\nNEW={d}/new\nswap_in \"$1\"\n")

        def run(keep, base, new):
            for n, text in (("base", base), ("new", new)):
                if text is not None:
                    with open(f"{d}/{n}", "w") as f:
                        f.write(text)
            r = subprocess.run(["bash", "-c", script, "x", keep], capture_output=True,
                               text=True, timeout=30)
            self.assertEqual(r.returncode, 0, r.stderr)
            return {n: open(f"{d}/{n}").read() for n in os.listdir(d)}
        self.assertEqual(run("1", "old", "fresh"), {"base": "fresh", "base.old": "old"})
        os.unlink(f"{d}/base.old")
        self.assertEqual(run("0", None, "fresh2"), {"base": "fresh2"})
        with open(f"{d}/base.old", "w") as f:
            f.write("stale")
        self.assertEqual(run("0", None, "fresh3"), {"base": "fresh3"})       # stale .old gone
        self.assertEqual(os.stat(f"{d}/base").st_mode & 0o777, 0o600)

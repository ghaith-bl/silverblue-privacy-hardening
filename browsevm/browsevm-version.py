#!/usr/bin/python3 -IB
"""browsevm/browsevm-version.py - browser versions of the browsevm base image: the
repositories' newest vs the base, and a new build vs the base before (docs/browsevm.md,
Updates). Run by browsevm.sh as nobody (setpriv), the program read from stdin, so it
needs no file access; nothing is written.

  python3 -I -B - newest <fedora release> "<base.info text>"   < browsevm-version.py
      0 = the base has the newest of both browsers, 1 = a repository has a newer one
      (or the base lacks one), 2 = the check failed (network, metadata)
  python3 -I -B - older "<old base.info text>" "<new base.info text>"   < browsevm-version.py
      0 = no browser older than in the base before, 1 = one is older, 2 = bad input

newest reads each repository's metadata the way dnf does: the repo file (the same URL as
the kickstart) -> baseurl -> repodata/repomd.xml -> the primary list, its checksum from
repomd checked. https only (redirects too), size limits on every download and on the
unpacked list. The package signature is not involved: dnf checks it inside the build.
The answer only decides when to rebuild: a wrong "newer" costs one build, a wrong
"same" waits for the weekly rebuild. A browser older than in the base before (a
repository or mirror serving an old, signed version: a downgrade / freeze attack) makes
a build not good (browsevm.sh update keeps the old base).

Versions compare as rpm does (rpmvercmp: "~" sorts before anything, "^" after the base
version). The epoch is not compared: base.info has rpm -q's name-version-release.arch,
without the epoch, and neither repository sets one.
"""

import bz2
import gzip
import hashlib
import io
import lzma
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

# same URLs as browsevm.ks (%post) and browsevm.sh (tests/test_browsevm_version.py)
REPOS = (
    ("mullvad-browser", "https://repository.mullvad.net/rpm/stable/mullvad.repo"),
    ("brave-browser", "https://brave-browser-rpm-release.s3.brave.com/brave-browser.repo"),
)
ARCHES = ("x86_64", "noarch")
REPO_FILE_MAX = 64 << 10
REPOMD_MAX = 1 << 20
PRIMARY_MAX = 64 << 20               # compressed download
UNPACKED_MAX = 512 << 20             # the list after unpacking
TIMEOUT = 60
REPO_NS = "{http://linux.duke.edu/metadata/repo}"
COMMON_NS = "{http://linux.duke.edu/metadata/common}"
NAME_RE = re.compile(r"[a-z0-9][a-z0-9._+-]{0,99}")
VR_RE = re.compile(r"[A-Za-z0-9._+~^]{1,64}")


class CheckError(Exception):
    pass


# --- rpm version compare ---------------------------------------------------------------

_SEG = re.compile(r"[0-9]+|[A-Za-z]+|~|\^")


def vercmp(a: str, b: str) -> int:
    """rpmvercmp(a, b): -1, 0, 1. Segments of digits or letters; separators ignored;
    digits beat letters; "~" before anything (also the end), "^" after the end but
    before any other segment."""
    if a == b:
        return 0
    sa, sb = _SEG.findall(a), _SEG.findall(b)
    i = 0
    while True:
        x = sa[i] if i < len(sa) else None
        y = sb[i] if i < len(sb) else None
        if x == "~" or y == "~":
            if x != y:
                return -1 if x == "~" else 1
        elif x == "^" or y == "^":
            if x is None:
                return -1
            if y is None:
                return 1
            if x != y:
                return -1 if x == "^" else 1
        elif x is None or y is None:
            if x is None and y is None:
                return 0
            return -1 if x is None else 1
        elif x.isdigit() != y.isdigit():
            return 1 if x.isdigit() else -1
        elif x.isdigit():
            nx, ny = int(x), int(y)
            if nx != ny:
                return 1 if nx > ny else -1
        elif x != y:
            return 1 if x > y else -1
        if x is None and y is None:
            return 0
        i += 1


def vr_cmp(a: tuple, b: tuple) -> int:
    """(version, release) pairs."""
    return vercmp(a[0], b[0]) or vercmp(a[1], b[1])


def vr_text(vr) -> str:
    return f"{vr[0]}-{vr[1]}" if vr else "none"


# --- base.info -------------------------------------------------------------------------

def parse_info(text: str) -> dict:
    """base.info 'browser <name>-<version>-<release>.<arch>' lines -> {name: (v, r)}
    for the names in REPOS; anything else ignored."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[0] != "browser":
            continue
        nvra = parts[1]
        for name, _ in REPOS:
            if not nvra.startswith(name + "-"):
                continue
            rest = nvra[len(name) + 1:]
            for arch in ARCHES:
                if rest.endswith("." + arch):
                    rest = rest[:-len(arch) - 1]
            v, _, r = rest.rpartition("-")
            if VR_RE.fullmatch(v or "") and VR_RE.fullmatch(r):
                out[name] = (v, r)
    return out


# --- repository metadata ---------------------------------------------------------------

class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise CheckError(f"redirect to a non-https address refused: {clean(newurl)}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnly)


def clean(s: str, n: int = 120) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", str(s))[:n]


def fetch(url: str, limit: int) -> bytes:
    if urllib.parse.urlsplit(url).scheme != "https":
        raise CheckError(f"not https: {clean(url)}")
    req = urllib.request.Request(url, headers={"User-Agent": "dnf"})
    try:
        with _OPENER.open(req, timeout=TIMEOUT) as r:
            data = r.read(limit + 1)
    except CheckError:
        raise
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise CheckError(f"{clean(url)}: {clean(e)}") from None
    if len(data) > limit:
        raise CheckError(f"{clean(url)}: larger than {limit} bytes")
    return data


def baseurl(repo_text: str, release: str) -> str:
    """The first https baseurl of the repo file, $basearch / $releasever filled in."""
    for line in repo_text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key.strip() == "baseurl":
            for url in value.split():
                url = url.replace("$basearch", "x86_64").replace("$releasever", release)
                if urllib.parse.urlsplit(url).scheme == "https" and "$" not in url:
                    return url.rstrip("/") + "/"
    raise CheckError("repo file without an https baseurl (metalink / mirrorlist not used)")


def primary_location(repomd: bytes) -> tuple:
    """repomd.xml -> (href, checksum type, checksum) of the primary list."""
    try:
        root = ET.fromstring(repomd)
    except ET.ParseError as e:
        raise CheckError(f"repomd.xml: {clean(e)}") from None
    for data in root.iter(REPO_NS + "data"):
        if data.get("type") != "primary":
            continue
        loc = data.find(REPO_NS + "location")
        ck = data.find(REPO_NS + "checksum")
        if loc is None or ck is None or not loc.get("href"):
            break
        kind = (ck.get("type") or "").lower()
        if kind not in ("sha256", "sha512"):
            raise CheckError(f"repomd.xml: checksum type {clean(kind)} not used")
        href = loc.get("href")
        if href.startswith("/") or ".." in href.split("/") or "://" in href:
            raise CheckError(f"repomd.xml: odd location {clean(href)}")
        return href, kind, (ck.text or "").strip().lower()
    raise CheckError("repomd.xml: no primary list")


def _zstd():
    """Python 3.14's compression.zstd (PEP 784), None before 3.14."""
    try:
        from compression import zstd
    except ImportError:
        return None
    return zstd


def unpack(href: str, data: bytes) -> bytes:
    """Mullvad's repository lists are zstd (host 2026-12-06), Brave's gzip."""
    errors = (OSError, EOFError, lzma.LZMAError, ValueError)
    if href.endswith(".zst"):
        zstd = _zstd()
        if zstd is None:
            raise CheckError(f"primary list is zstd, needs Python 3.14 (compression.zstd): "
                             f"{clean(href)}")
        d = zstd.ZstdFile(io.BytesIO(data))
        errors = errors + (zstd.ZstdError,)
    elif href.endswith(".gz"):
        d = gzip.GzipFile(fileobj=io.BytesIO(data))
    elif href.endswith(".xz"):
        d = lzma.LZMAFile(io.BytesIO(data))
    elif href.endswith(".bz2"):
        d = bz2.BZ2File(io.BytesIO(data))
    elif href.endswith(".xml"):
        d = io.BytesIO(data)
    else:
        raise CheckError(f"primary list compression not supported: {clean(href)}")
    try:
        out = d.read(UNPACKED_MAX + 1)
    except errors as e:
        raise CheckError(f"primary list: {clean(e)}") from None
    if len(out) > UNPACKED_MAX:
        raise CheckError(f"primary list: more than {UNPACKED_MAX} bytes unpacked")
    return out


def newest_in(primary: bytes, name: str):
    """The highest (version, release) of package `name` (x86_64 / noarch), or None."""
    best = None
    try:
        for _, el in ET.iterparse(io.BytesIO(primary), events=("end",)):
            if el.tag != COMMON_NS + "package":
                continue
            if (el.findtext(COMMON_NS + "name") == name
                    and el.findtext(COMMON_NS + "arch") in ARCHES):
                v = el.find(COMMON_NS + "version")
                vr = (v.get("ver") or "", v.get("rel") or "") if v is not None else ("", "")
                if VR_RE.fullmatch(vr[0]) and VR_RE.fullmatch(vr[1]):
                    if best is None or vr_cmp(vr, best) > 0:
                        best = vr
            el.clear()
    except ET.ParseError as e:
        raise CheckError(f"primary list: {clean(e)}") from None
    return best


def repo_newest(name: str, repo_url: str, release: str, get=fetch):
    base = baseurl(get(repo_url, REPO_FILE_MAX).decode("utf-8", "replace"), release)
    href, kind, want = primary_location(get(base + "repodata/repomd.xml", REPOMD_MAX))
    data = get(base + href, PRIMARY_MAX)
    if hashlib.new(kind, data).hexdigest() != want:
        raise CheckError(f"{name}: primary list checksum does not match repomd.xml")
    return newest_in(unpack(href, data), name)


# --- commands ---------------------------------------------------------------------------

def cmd_newest(release: str, info_text: str, get=fetch, out=print) -> int:
    base = parse_info(info_text)
    newer = failed = False
    for name, url in REPOS:
        have = base.get(name)
        try:
            top = repo_newest(name, url, release, get)
        except CheckError as e:
            out(f"{name}: base {vr_text(have)}, repository: check failed: {e}")
            failed = True
            continue
        if top is None:
            out(f"{name}: base {vr_text(have)}, repository: package not found")
            failed = True
        elif have is None or vr_cmp(top, have) > 0:
            out(f"{name}: base {vr_text(have)}, repository {vr_text(top)}: newer")
            newer = True
        else:
            out(f"{name}: base {vr_text(have)}, repository {vr_text(top)}: same")
    if newer:
        return 1
    return 2 if failed else 0


def cmd_older(old_text: str, new_text: str, out=print) -> int:
    old, new = parse_info(old_text), parse_info(new_text)
    if not new:
        out("new build: no browser versions")
        return 2
    rc = 0
    for name, _ in REPOS:
        if name not in old:
            continue
        if name not in new:
            out(f"{name}: {vr_text(old[name])} before, none now")
            rc = 1
        elif vr_cmp(new[name], old[name]) < 0:
            out(f"{name}: OLDER than before: {vr_text(old[name])} -> {vr_text(new[name])}")
            rc = 1
        else:
            out(f"{name}: {vr_text(old[name])} -> {vr_text(new[name])}")
    return rc


def main(argv) -> int:
    if len(argv) == 3 and argv[0] == "newest" and re.fullmatch(r"[0-9]{2}", argv[1]):
        return cmd_newest(argv[1], argv[2])
    if len(argv) == 3 and argv[0] == "older":
        return cmd_older(argv[1], argv[2])
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

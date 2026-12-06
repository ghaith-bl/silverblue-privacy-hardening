#!/usr/bin/env python3
# tests for tools/release-tag.sh: key / selftest / sign / push with a fake ssh-keygen
# (no OpenSSH needed). The fake's signature is the sha256 of the signed data and the
# key's public part: changed data or another key does not verify, as with the real one.
# Repos: a bare origin, the admin's clone (signs), the daily user's clone (pushes).
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "release-tag.sh")
MAIL = "12345+someone@users.noreply.github.com"

FAKE_SSH_KEYGEN = r"""#!/bin/sh
# fake ssh-keygen (tests/test_release_tag.py)
f=; s=; I=; mode=; t=0
while [ $# -gt 0 ]; do
  case $1 in
    -Y) mode=$2; shift;;
    -f) f=$2; shift;;
    -s) s=$2; shift;;
    -I) I=$2; shift;;
    -n|-C|-a|-P) shift;;
    -t) t=1; shift;;
    -y) mode=pub;;
    -lf) mode=fp; f=$2; shift;;
    -q|-U|-O*) ;;
    *) last=$1;;
  esac
  shift
done
pubkey() { awk '{print $2}' "$1"; }
case $mode in
  "")
    [ "$t" = 1 ] || exit 2
    id=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
    printf 'FAKEKEY pass=%s id=%s\n' "${FAKE_PASS:-yes}" "$id" > "$f"
    printf 'ssh-ed25519 AAAAFAKE%s release-signing\n' "$id" > "$f.pub";;
  pub) grep -q 'pass=no' "$f" || exit 1; cat "$f.pub";;
  fp) echo "256 SHA256:fake release-signing (ED25519)";;
  sign)
    k=$(pubkey "$f.pub")
    h=$( { cat "$last"; printf '%s' "$k"; } | sha256sum | cut -c1-64)
    printf -- '-----BEGIN SSH SIGNATURE-----\n%s %s\n-----END SSH SIGNATURE-----\n' "$k" "$h" > "$last.sig";;
  find-principals)
    k=$(sed -n 2p "$s" | cut -d' ' -f1)
    p=$(awk -v k="$k" '$4 == k {print $1; exit}' "$f")
    [ -n "$p" ] || exit 1
    echo "$p";;
  verify)
    k=$(sed -n 2p "$s" | cut -d' ' -f1); want=$(sed -n 2p "$s" | cut -d' ' -f2)
    awk -v k="$k" -v p="$I" '$1 == p && $4 == k {ok=1} END {exit !ok}' "$f" || exit 255
    h=$( { cat; printf '%s' "$k"; } | sha256sum | cut -c1-64)
    if [ "$h" = "$want" ]; then
      echo "Good \"git\" signature for $I with ED25519 key SHA256:fake"; exit 0
    fi
    echo "Signature verification failed"; exit 255;;
  check-novalidate)
    cat > /dev/null; echo "Good \"git\" signature with ED25519 key SHA256:fake";;
  *) exit 2;;
esac
"""


class ReleaseTag(unittest.TestCase):
    def setUp(self):
        if shutil.which("git") is None:
            self.skipTest("no git")
        if os.geteuid() == 0 and not self._testMethodName.startswith("test_root"):
            self.skipTest("as a user (the root run checks the refusal only)")
        self.d = tempfile.mkdtemp()
        # a git that still writes in the background must not fail the cleanup
        self.addCleanup(shutil.rmtree, self.d, ignore_errors=True)
        d = self.d
        os.mkdir(os.path.join(d, "bin"))
        fake = os.path.join(d, "bin", "ssh-keygen")
        with open(fake, "w") as f:
            f.write(FAKE_SSH_KEYGEN)
        os.chmod(fake, 0o755)
        self.env = dict(os.environ, PATH=f"{d}/bin:/usr/bin:/bin", HOME=d,
                        RELEASE_KEY=f"{d}/admin/.ssh/release-signing",
                        RELEASE_OUTBOX=f"{d}/outbox", GIT_CONFIG_NOSYSTEM="1",
                        GIT_CONFIG_GLOBAL=f"{d}/gitconfig", FAKE_PASS="yes")
        with open(f"{d}/gitconfig", "w") as f:
            # no git work in the background: a push to the bare origin starts `gc --auto`
            # there detached; it was still writing (bitmap-ref-tips_*) while the test
            # removed the folder (CI 2026-12-06: FileNotFoundError in rmtree)
            f.write("[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n"
                    "[gc]\n\tauto = 0\n\tautoDetach = false\n[receive]\n\tautogc = false\n"
                    "[maintenance]\n\tauto = false\n[fetch]\n\twriteCommitGraph = false\n"
                    "[protocol \"file\"]\n\tallow = always\n")
        self.origin = f"{d}/sectop.git"
        self.git("init", "-q", "--bare", "-b", "main", self.origin)
        self.admin = f"{d}/admin-clone"
        self.daily = f"{d}/daily-clone"
        self.git("clone", "-q", self.origin, self.admin)
        os.makedirs(f"{self.admin}/docs")
        with open(f"{self.admin}/README.md", "w") as f:
            f.write("x\n")
        self.commit(self.admin, "first")
        self.git("-C", self.admin, "push", "-q", "origin", "main")
        self.git("clone", "-q", self.origin, self.daily)
        self.tree = self.out("-C", self.admin, "rev-parse", "HEAD^{tree}")

    def git(self, *args):
        subprocess.run(["git", *args], check=True, env=self.env, capture_output=True)

    def out(self, *args):
        return subprocess.run(["git", *args], check=True, env=self.env, capture_output=True,
                              text=True).stdout.strip()

    def commit(self, repo, msg, mail=MAIL):
        self.git("-C", repo, "add", "-A")
        self.git("-C", repo, "-c", "user.name=someone", "-c", f"user.email={mail}",
                 "commit", "-q", "-m", msg)

    def tool(self, *args, tty_answer=None):
        if tty_answer is None:
            return subprocess.run(["bash", TOOL, *args], env=self.env, capture_output=True,
                                  text=True, timeout=60, stdin=subprocess.DEVNULL)
        # the answer goes to /dev/tty: the tool runs on a terminal of its own (pty.spawn:
        # new session, the pty as its controlling terminal; no util-linux script needed,
        # Silverblue does not ship it)
        spawn = "import pty, sys; sys.exit(pty.spawn(sys.argv[1:]) >> 8)"
        return subprocess.run([sys.executable, "-I", "-c", spawn, "bash", TOOL, *args],
                              env=self.env, capture_output=True, text=True, timeout=60,
                              input=tty_answer + "\n")

    def allowed_from_key(self):
        """What the release bundle commits: docs/allowed_signers with the public key."""
        with open(self.env["RELEASE_KEY"] + ".pub") as f:
            t, k, _ = f.read().split()
        for repo in (self.admin,):
            with open(f"{repo}/docs/allowed_signers", "w") as f:
                f.write(f'{MAIL} namespaces="git" {t} {k}\n')
            self.commit(repo, "allowed signers")
            self.git("-C", repo, "push", "-q", "origin", "main")
        self.git("-C", self.daily, "pull", "-q", "--ff-only")
        self.tree = self.out("-C", self.admin, "rev-parse", "HEAD^{tree}")

    def test_key_once_with_passphrase(self):
        r = self.tool("key")
        self.assertEqual(r.returncode, 0, r.stderr)
        key = self.env["RELEASE_KEY"]
        self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(key)).st_mode & 0o777, 0o700)
        self.assertIn("ssh-ed25519 AAAAFAKE", r.stdout)
        r = self.tool("key")
        self.assertEqual(r.returncode, 1)
        self.assertIn("exists", r.stderr)
        os.unlink(key)
        os.unlink(key + ".pub")
        self.env["FAKE_PASS"] = "no"
        r = self.tool("key")
        self.assertEqual(r.returncode, 1)
        self.assertIn("empty passphrase: key removed", r.stderr)
        self.assertFalse(os.path.exists(key))

    def test_selftest(self):
        self.assertEqual(self.tool("key").returncode, 0)
        r = self.tool("selftest")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('Good "git" signature for selftest@localhost', r.stdout)

    def test_sign_then_push(self):
        self.assertEqual(self.tool("key").returncode, 0)
        self.allowed_from_key()
        r = self.tool("sign", self.admin, "v0.2.1", self.tree)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        bundle = f"{self.d}/outbox/sectop-v0.2.1.bundle"
        self.assertEqual(os.stat(bundle).st_mode & 0o777, 0o644)
        self.assertEqual(self.out("-C", self.admin, "cat-file", "-t", "v0.2.1"), "tag")
        tag = self.out("-C", self.admin, "cat-file", "-p", "v0.2.1")
        self.assertIn(f"tagger someone <{MAIL}>", tag)
        self.assertIn("-----BEGIN SSH SIGNATURE-----", tag)
        self.assertIn("sectop v0.2.1", tag)
        # daily: answer n -> verified, kept here, not pushed
        r = self.tool("push", self.daily, "v0.2.1", bundle, tty_answer="n")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f'Good "git" signature for {MAIL}', r.stdout)
        self.assertIn("not pushed", r.stdout)
        self.assertEqual(self.out("ls-remote", "--tags", self.origin), "")
        self.git("-C", self.daily, "tag", "-d", "v0.2.1")
        # the y key of the Arabic layout pushes as well
        r = self.tool("push", self.daily, "v0.2.1", bundle, tty_answer="\u063a")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("pushed: v0.2.1", r.stdout)
        self.assertIn("refs/tags/v0.2.1", self.out("ls-remote", "--tags", self.origin))
        # again: the tag is on GitHub now
        r = self.tool("sign", self.admin, "v0.2.1", self.tree)
        self.assertEqual(r.returncode, 1)

    def test_sign_refusals(self):
        self.assertEqual(self.tool("key").returncode, 0)
        r = self.tool("sign", self.admin, "v0.2.1", "0" * 40)
        self.assertIn("HEAD tree", r.stderr)
        r = self.tool("sign", self.admin, "0.2.1", self.tree)
        self.assertIn("vX.Y.Z", r.stderr)
        with open(f"{self.admin}/README.md", "a") as f:
            f.write("y\n")
        r = self.tool("sign", self.admin, "v0.2.1", self.tree)
        self.assertIn("worktree not clean", r.stderr)
        self.commit(self.admin, "local only")
        r = self.tool("sign", self.admin, "v0.2.1", self.tree)
        self.assertIn("HEAD is not origin/main", r.stderr)
        self.git("-C", self.admin, "reset", "-q", "--hard", "origin/main")
        with open(f"{self.admin}/README.md", "a") as f:
            f.write("z\n")
        self.commit(self.admin, "own mail", mail="me@example.org")
        self.git("-C", self.admin, "push", "-q", "origin", "main")
        tree = self.out("-C", self.admin, "rev-parse", "HEAD^{tree}")
        r = self.tool("sign", self.admin, "v0.2.1", tree)
        self.assertIn("not a GitHub noreply address", r.stderr)
        self.assertEqual(self.out("-C", self.admin, "tag"), "")
        os.chmod(self.env["RELEASE_KEY"], 0o644)
        r = self.tool("sign", self.admin, "v0.2.1", tree)
        self.assertIn("not 0600", r.stderr)

    def test_push_refuses_other_key_and_other_commit(self):
        self.assertEqual(self.tool("key").returncode, 0)
        self.allowed_from_key()
        # a tag signed by another key (a swapped bundle): not taken
        key = self.env["RELEASE_KEY"]
        os.rename(key, key + ".real")
        os.rename(key + ".pub", key + ".pub.real")
        self.assertEqual(self.tool("key").returncode, 0)
        r = self.tool("sign", self.admin, "v0.2.1", self.tree)
        self.assertEqual(r.returncode, 0, r.stderr)
        bundle = f"{self.d}/outbox/sectop-v0.2.1.bundle"
        r = self.tool("push", self.daily, "v0.2.1", bundle, tty_answer="y")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not verify with docs/allowed_signers: removed", r.stdout + r.stderr)
        self.assertEqual(self.out("-C", self.daily, "tag"), "")
        self.assertEqual(self.out("ls-remote", "--tags", self.origin), "")
        # the right key, but main moved on since: the tag is not on HEAD
        self.git("-C", self.admin, "tag", "-d", "v0.2.1")
        os.replace(key + ".real", key)
        os.replace(key + ".pub.real", key + ".pub")
        r = self.tool("sign", self.admin, "v0.2.1", self.tree)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(f"{self.admin}/README.md", "a") as f:
            f.write("later\n")
        self.git("-C", self.admin, "tag", "-d", "v0.2.1")
        self.commit(self.admin, "later")
        self.git("-C", self.admin, "push", "-q", "origin", "main")
        self.git("-C", self.daily, "pull", "-q", "--ff-only")
        r = self.tool("push", self.daily, "v0.2.1", bundle, tty_answer="y")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("does not point to HEAD", r.stdout + r.stderr)
        self.assertEqual(self.out("-C", self.daily, "tag"), "")

    def test_root_refused(self):
        if os.geteuid() != 0:
            self.skipTest("root only")
        for args in (["key"], ["sign", self.admin, "v0.2.1", self.tree],
                     ["push", self.daily, "v0.2.1", "/nonexistent"]):
            r = self.tool(*args)
            self.assertEqual(r.returncode, 1, args)
            self.assertIn("not root", r.stderr)

    def test_ascii_and_mode(self):
        with open(TOOL, "rb") as f:
            data = f.read()
        self.assertFalse([b for b in data if b > 0x7e or (b < 0x20 and b not in (9, 10))])
        self.assertTrue(os.access(TOOL, os.X_OK))
        r = subprocess.run(["bash", "-n", TOOL], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()

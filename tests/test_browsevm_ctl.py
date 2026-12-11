#
# tests for browsevm/browsevm-ctl.sh sock_give: the SPICE socket is handed over through one
# fd opened without following a link (the directory is qemu's: a path can be swapped).
# The python part of sock_give is cut out of the script and run as it is. No SELinux here:
# the MCS level is "" (the level step only warns when it fails).
# make_xml: the transient domain of a start, only from a file of root's that nobody else
# may write (cut out of the script, the owner check pointed at this test's user).
#
#   python3 -I -B -m unittest discover -s tests
#
import grp
import os
import pwd
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

CTL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   'browsevm', 'browsevm-ctl.sh')


def helper():
    """The python text between <<'PY' and PY in sock_give."""
    out, inside = [], False
    with open(CTL, encoding='ascii') as f:
        for line in f:
            if line.rstrip('\n').endswith("<<'PY'"):
                inside = True
                continue
            if inside and line.rstrip('\n') == 'PY':
                return ''.join(out)
            if inside:
                out.append(line)
    raise AssertionError('no sock_give python part in ' + CTL)


class SockGive(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ['rm', '-rf', self.d])
        self.me = pwd.getpwuid(os.getuid()).pw_name
        self.gid = os.getgid()
        self.code = helper()

    def run_give(self, name, owner=None, level=''):
        p = os.path.join(self.d, name)
        return subprocess.run([sys.executable, '-I', '-', p, owner or self.me, str(self.gid),
                               level], input=self.code, capture_output=True, text=True)

    def sock(self, name):
        s = socket.socket(socket.AF_UNIX)
        s.bind(os.path.join(self.d, name))
        self.addCleanup(s.close)
        return os.path.join(self.d, name)

    def test_socket_gets_group_and_mode(self):
        p = self.sock('spice.sock')
        os.chmod(p, 0o700)
        r = self.run_give('spice.sock')
        self.assertEqual(r.returncode, 0, r.stderr)
        st = os.lstat(p)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o660)
        self.assertEqual(st.st_gid, self.gid)

    def test_link_left_alone(self):
        target = os.path.join(self.d, 'host-file')
        with open(target, 'w', encoding='ascii') as f:
            f.write('x\n')
        os.chmod(target, 0o600)
        os.symlink(target, os.path.join(self.d, 'spice.sock'))
        r = self.run_give('spice.sock')
        self.assertEqual(r.returncode, 1)
        self.assertIn('not a socket', r.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o600)

    def test_regular_file_refused(self):
        with open(os.path.join(self.d, 'spice.sock'), 'w', encoding='ascii'):
            pass
        r = self.run_give('spice.sock')
        self.assertEqual(r.returncode, 1)
        self.assertIn('not a socket', r.stderr)

    def test_other_owner_refused(self):
        p = self.sock('spice.sock')
        os.chmod(p, 0o700)
        other = 'nobody' if os.getuid() == 0 else 'root'
        r = self.run_give('spice.sock', owner=other)
        self.assertEqual(r.returncode, 1)
        self.assertIn('not ' + other, r.stderr)
        self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode), 0o700)

    def test_missing_socket(self):
        r = self.run_give('spice.sock')
        self.assertEqual(r.returncode, 1)
        self.assertIn('spice.sock', r.stderr)

    def test_level_failure_only_warns(self):
        self.sock('spice.sock')
        r = self.run_give('spice.sock', level='s0:c1,c2')
        self.assertEqual(r.returncode, 0, r.stderr)
        if r.stdout:                      # no SELinux: the label step fails and warns
            self.assertIn('warning: MCS pair s0:c1,c2 not set', r.stdout)

    def test_unknown_owner(self):
        self.sock('spice.sock')
        names = {p.pw_name for p in pwd.getpwall()} | {g.gr_name for g in grp.getgrall()}
        ghost = next(n for n in ('qemu-none', 'qemu-none-1', 'qemu-none-2') if n not in names)
        r = self.run_give('spice.sock', owner=ghost)
        self.assertEqual(r.returncode, 1)


MAKE_CUT = r'/^make_xml()/,/^}/p'
DOMAIN = """<domain type='kvm'>
  <sysinfo type='smbios'>
    <oemStrings>
      <entry>browsevm-browser brave</entry>
    </oemStrings>
  </sysinfo>
</domain>
"""


class MakeXml(unittest.TestCase):
    """make_xml: the transient domain of one start, from a file root (here: this test's
    user) owns and nobody else may write."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ['rm', '-rf', self.d])
        self.src = os.path.join(self.d, 'domain.xml')
        self.out = os.path.join(self.d, 'out.xml')
        with open(self.src, 'w', encoding='ascii') as f:
            f.write(DOMAIN)
        os.chmod(self.src, 0o644)

    def make(self, browser='brave', src=None, uid=None):
        code = (f'source <(sed -n "{MAKE_CUT}" "$1"); say() {{ echo "$*"; }}; '
                f'XML_UID={os.getuid() if uid is None else uid}; make_xml "$2" "$3" "$4"')
        return subprocess.run(['bash', '-c', code, 'test', CTL, browser, src or self.src,
                               self.out], capture_output=True, text=True, timeout=30,
                              env={'PATH': '/usr/bin:/bin'})

    def test_browser_set(self):
        r = self.make('brave')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(self.out, encoding='ascii') as f:
            out = f.read()
        self.assertIn('<entry>browsevm-browser brave</entry>', out)
        self.assertEqual(out, DOMAIN)

    def test_old_entry_rewritten(self):
        """A domain file of before 2026-12-11 (Mullvad Browser's entry) starts Brave."""
        with open(self.src, 'w', encoding='ascii') as f:
            f.write(DOMAIN.replace('brave', 'mullvad'))
        r = self.make('brave')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(self.out, encoding='ascii') as f:
            out = f.read()
        self.assertNotIn('mullvad', out)
        self.assertEqual(out, DOMAIN)

    def test_group_writable_refused(self):
        os.chmod(self.src, 0o664)
        r = self.make()
        self.assertEqual(r.returncode, 1)
        self.assertIn('unwritable by others', r.stdout)

    def test_other_writable_refused(self):
        os.chmod(self.src, 0o646)
        self.assertEqual(self.make().returncode, 1)

    def test_other_owner_refused(self):
        r = self.make(uid=os.getuid() + 1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("not a regular file of root's", r.stdout)

    def test_link_refused(self):
        link = os.path.join(self.d, 'link.xml')
        os.symlink(self.src, link)
        r = self.make(src=link)
        self.assertEqual(r.returncode, 1)
        self.assertIn('not an absolute path to a file', r.stdout)

    def test_relative_path_refused(self):
        self.assertEqual(self.make(src='domain.xml').returncode, 1)

    def test_no_browser_entry_refused(self):
        with open(self.src, 'w', encoding='ascii') as f:
            f.write('<domain/>\n')
        r = self.make()
        self.assertEqual(r.returncode, 1)
        self.assertIn('no browser entry', r.stdout)


if __name__ == '__main__':
    unittest.main()

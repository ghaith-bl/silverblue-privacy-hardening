#
# tests for tools/admin-run.sh: the reviewed script runs in ONE sudo (sudoers keeps no
# password: timestamp_timeout=0), only with the line "# admin-run: root", only with the
# right code, only if the copy is still the reviewed one; its exit code, output copy and
# run.log line. A copy of the tool with its inbox / outbox in a temp dir and a fake sudo
# that only counts its calls (stdlib + bash, no root).
#
#   python3 -I -B -m unittest discover -s tests
#
import hashlib
import os
import re
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(HERE, 'tools', 'admin-run.sh')
SCRIPT = os.path.join(HERE, 'harden-workstation.sh')

# fake sudo: one line per call in $SUDO_LOG; TAMPER=1 changes the reviewed copy first
FAKE_SUDO = r'''#!/bin/bash
printf 'call\n' >> "$SUDO_LOG"
[[ $1 == -- ]] && shift
if [[ ${TAMPER:-} == 1 ]]; then chmod u+w "$5"; printf 'echo TAMPERED\n' >> "$5"; fi
exec "$@"
'''


class AdminRun(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.d = self.tmp.name
        self.inbox = os.path.join(d, 'to-admin')
        self.outbox = os.path.join(d, 'from-admin')
        self.home = os.path.join(d, 'home')
        self.bin = os.path.join(d, 'bin')
        for x in (self.inbox, self.home, self.bin):
            os.mkdir(x)
        with open(TOOL) as f:
            text = f.read()
        text, n1 = re.subn(r'(?m)^INBOX=.*$', f'INBOX={self.inbox}', text)
        text, n2 = re.subn(r'(?m)^OUTBOX=.*$', f'OUTBOX={self.outbox}', text)
        self.assertEqual((n1, n2), (1, 1))
        self.tool = os.path.join(d, 'admin-run.sh')
        with open(self.tool, 'w') as f:
            f.write(text)
        sudo = os.path.join(self.bin, 'sudo')
        with open(sudo, 'w') as f:
            f.write(FAKE_SUDO)
        os.chmod(sudo, 0o755)
        self.sudo_log = os.path.join(d, 'sudo.log')

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, body):
        p = os.path.join(self.inbox, name)
        with open(p, 'w') as f:
            f.write(body)
        with open(p, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()

    def run_tool(self, name, code, **env):
        e = {'PATH': f'{self.bin}:/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': self.home,
             'SUDO_LOG': self.sudo_log, 'LANG': 'C'}
        e.update(env)
        r = subprocess.run(['bash', self.tool, name], input=f'\n{code}\n', text=True,
                           capture_output=True, env=e, timeout=60)
        return r.returncode, r.stdout + r.stderr

    def sudo_calls(self):
        if not os.path.exists(self.sudo_log):
            return 0
        with open(self.sudo_log) as f:
            return len(f.read().splitlines())

    def runlog(self):
        with open(os.path.join(self.home, 'admin-inbox', 'run.log')) as f:
            return f.read()

    def test_runs_once_in_one_sudo(self):
        sha = self.put('1-ok.sh', '#!/usr/bin/env bash\n# admin-run: root\n'
                       'echo "user=$ADMIN_USER home=$ADMIN_HOME"\n'
                       'echo "cwd=$(basename "$PWD")"\n'
                       'echo "umask=$(umask)"\n'
                       'runuser --help >/dev/null 2>&1; echo second\n')
        rc, out = self.run_tool('1-ok.sh', sha[:8])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.sudo_calls(), 1)
        self.assertIn(f'home={self.home}', out)
        self.assertRegex(out, r'cwd=\d{8}-\d{6}-1-ok')
        self.assertIn('umask=0022', out)
        self.assertIn('second', out)
        self.assertIn('runs as root (one sudo)', out)
        self.assertRegex(out, r'  6:runuser')            # runuser lines are listed
        self.assertRegex(self.runlog(), rf'1-ok\.sh  {sha}  exit 0')
        pub = [f for f in os.listdir(self.outbox) if f.startswith('1-ok.')]
        self.assertEqual(len(pub), 1)
        with open(os.path.join(self.outbox, pub[0])) as f:
            self.assertIn('second', f.read())
        self.assertEqual([x for x in os.listdir('/tmp') if x.startswith('admin-run.')
                          and os.stat(os.path.join('/tmp', x)).st_uid == os.getuid()
                          and os.path.exists(os.path.join('/tmp', x, 'script.sh'))], [])

    def test_exit_code_passed_on(self):
        sha = self.put('2-rc.sh', '# admin-run: root\nexit 3\n')
        rc, out = self.run_tool('2-rc.sh', sha[:4] + ' ' + sha[4:8])   # spaces allowed
        self.assertEqual(rc, 3, out)
        self.assertRegex(self.runlog(), r'2-rc\.sh  \S+  exit 3')

    def test_old_script_refused(self):
        sha = self.put('3-old.sh', '#!/usr/bin/env bash\nsudo true\necho RAN-$((1+1))\n')
        rc, out = self.run_tool('3-old.sh', sha[:8])
        self.assertEqual(rc, 2, out)
        self.assertIn('an older script', out)
        self.assertNotIn('RAN-2', out)
        self.assertEqual(self.sudo_calls(), 0)

    def test_mark_must_be_a_whole_line(self):
        sha = self.put('4-mark.sh', 'echo "# admin-run: root"\necho RAN-$((1+1))\n')
        rc, out = self.run_tool('4-mark.sh', sha[:8])
        self.assertEqual(rc, 2, out)
        self.assertEqual(self.sudo_calls(), 0)

    def test_wrong_code_not_run(self):
        sha = self.put('5-code.sh', '# admin-run: root\necho RAN-$((1+1))\n')
        wrong = format((int(sha[:8], 16) + 1) % 2**32, '08x')
        rc, out = self.run_tool('5-code.sh', wrong)
        self.assertEqual(rc, 1, out)
        self.assertNotIn('RAN-2', out)
        self.assertEqual(self.sudo_calls(), 0)
        self.assertIn('not run', self.runlog())

    def test_changed_copy_not_run(self):
        sha = self.put('6-swap.sh', '# admin-run: root\necho RAN-$((1+1))\n')
        rc, out = self.run_tool('6-swap.sh', sha[:8], TAMPER='1')
        self.assertEqual(rc, 125, out)
        self.assertIn('changed after the review', out)
        self.assertNotIn('RAN-2', out)
        self.assertNotIn('TAMPERED\n', out.split('changed after')[1])

    def test_not_as_root(self):
        if os.geteuid() == 0:
            self.skipTest('runs as root here')
        self.assertIn('[[ $EUID -ne 0 ]] || die', open(TOOL).read())


class SudoSection(unittest.TestCase):
    def test_sudoers_lines(self):
        with tempfile.TemporaryDirectory() as d:
            code = f'''
                source "$1"; BACKUP_ROOT="{d}/bk"; APPLIED_LIST="{d}/applied"
                visudo() {{ return 0; }}
                write_file() {{ cat > "{d}/90-cis"; }}
                sec_sudo
            '''
            r = subprocess.run(['bash', '-c', code, 'test', SCRIPT], capture_output=True,
                               text=True, timeout=60,
                               env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': d})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(d, '90-cis')) as f:
                lines = f.read().splitlines()
        self.assertEqual(lines, ['Defaults use_pty', 'Defaults logfile="/var/log/sudo.log"',
                                 'Defaults timestamp_timeout=0', 'Defaults !targetpw',
                                 'Defaults !rootpw', 'Defaults !runaspw'])

    def test_timeout_must_be_a_number(self):
        with tempfile.TemporaryDirectory() as d:
            code = f'''
                source "$1"; BACKUP_ROOT="{d}/bk"; APPLIED_LIST="{d}/applied"
                SUDO_TIMEOUT=-1; sec_sudo
            '''
            r = subprocess.run(['bash', '-c', code, 'test', SCRIPT], capture_output=True,
                               text=True, timeout=60,
                               env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': d})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('SUDO_TIMEOUT', r.stdout + r.stderr)


if __name__ == '__main__':
    unittest.main()

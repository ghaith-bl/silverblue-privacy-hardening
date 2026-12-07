#
# tests for the browsevm base image (browsevm/browsevm.ks):
# - pin_key (cut out of %post): a vendor key is used only when every primary key in the
#   file is pinned; the repo file then points at the local copy only
# - the files %post writes: Brave policies, Brave's Local State (filter lists), the guest
#   sysctl file, kernel arguments, the kiosk unit's crash limit, the SELinux boolean unit
# - browsevm.sh build_good: a build without both "key ... pinned ok" lines is not good
#
#   python3 -I -B -m unittest discover -s tests
#
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KS = os.path.join(ROOT, 'browsevm', 'browsevm.ks')
SH = os.path.join(ROOT, 'browsevm', 'browsevm.sh')
ENV = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}

with open(KS, encoding='ascii') as _f:
    KSTEXT = _f.read()
POST = KSTEXT.split('\n%post\n', 1)[1].split('\n%end\n', 1)[0]


def heredoc(tag):
    """text of the first <<'TAG' heredoc in %post"""
    m = re.search(r"<<'%s'\n(.*?)\n%s\n" % (tag, tag), POST, re.S)
    if not m:
        raise AssertionError(f'no heredoc {tag}')
    return m.group(1)


def var(name):
    m = re.search(r'^%s="([^"]*)"' % name, POST, re.M)
    if not m:
        raise AssertionError(f'no {name}')
    return m.group(1).split()


def gen_key(home, uid):
    subprocess.run(['gpg', '--homedir', home, '--batch', '--quiet', '--passphrase', '',
                    '--quick-gen-key', uid, 'ed25519', 'sign', 'never'],
                   check=True, capture_output=True, timeout=60, env=ENV)
    out = subprocess.run(['gpg', '--homedir', home, '--batch', '--with-colons',
                          '--list-keys', uid], check=True, capture_output=True,
                         text=True, timeout=30, env=ENV).stdout
    return [l.split(':')[9] for l in out.splitlines() if l.startswith('fpr:')][0]


@unittest.skipUnless(shutil.which('gpg'), 'gpg missing')
class PinKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='bvk')
        home = os.path.join(cls.tmp, 'gnupg')
        os.mkdir(home, 0o700)
        cls.fa = gen_key(home, 'vendor a <a@example.org>')
        cls.fb = gen_key(home, 'vendor b <b@example.org>')
        cls.one = os.path.join(cls.tmp, 'one.asc')
        cls.two = os.path.join(cls.tmp, 'two.asc')
        for path, uids in ((cls.one, ['vendor a']), (cls.two, ['vendor a', 'vendor b'])):
            with open(path, 'wb') as f:
                f.write(subprocess.run(['gpg', '--homedir', home, '--batch', '--armor',
                                        '--export'] + uids, check=True, capture_output=True,
                                       timeout=30, env=ENV).stdout)

    @classmethod
    def tearDownClass(cls):
        # the agent gpg started for the key generation ends with the test
        if shutil.which('gpgconf'):
            subprocess.run(['gpgconf', '--homedir', os.path.join(cls.tmp, 'gnupg'), '--kill', 'all'],
                           capture_output=True, timeout=30, env=ENV)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_pin(self, keyfile, pins, repo_text, curl_rc=0):
        d = tempfile.mkdtemp(dir=self.tmp)
        repo = os.path.join(d, 'vendor.repo')
        with open(repo, 'w', encoding='ascii') as f:
            f.write(repo_text)
        func = re.search(r'^pin_key\(\) \{\n.*?\n\}\n', POST, re.S | re.M).group(0)
        code = ('say() { echo "BROWSEVM: $*"; }\n'
                'curl() { local o=""; while [ $# -gt 0 ]; do [ "$1" = -o ] && o=$2; shift; done\n'
                '  [ "$CURL_RC" = 0 ] || return "$CURL_RC"; cp "$KEYSRC" "$o"; }\n'
                + func + 'KEYDIR="$1/keys"\npin_key vendor "$1/vendor.repo" "$2"\n')
        r = subprocess.run(['bash', '-c', code, 'test', d, pins], capture_output=True,
                           text=True, timeout=60,
                           env=dict(ENV, KEYSRC=keyfile, CURL_RC=str(curl_rc)))
        with open(repo, encoding='ascii') as f:
            after = f.read()
        key = os.path.join(d, 'keys', 'browsevm-vendor.asc')
        return r, after, os.path.exists(key), d

    REPO = ('[vendor-stable]\nname=Vendor\nbaseurl=https://example.org/$basearch\n'
            'gpgcheck=0\npkg_gpgcheck=0\ngpgkey=https://example.org/key.asc\n'
            '       https://evil.example/second.asc\n'
            '[vendor-beta]\nname=Vendor beta\nenabled=0\n')

    def test_pinned_key_used_from_local_copy_only(self):
        r, after, has_key, d = self.run_pin(self.one, f'{self.fa}\n   OTHER', self.REPO)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f'BROWSEVM: key vendor pinned ok: {self.fa}', r.stdout)
        self.assertTrue(has_key)
        local = f'gpgkey=file://{d}/keys/browsevm-vendor.asc'
        self.assertEqual(after.count('gpgcheck=1'), 2)
        self.assertEqual(after.count(local), 2)
        self.assertNotIn('https://example.org/key.asc', after)
        self.assertNotIn('evil.example', after)
        self.assertNotIn('gpgcheck=0', after)
        self.assertNotIn('pkg_gpgcheck', after)
        self.assertIn('baseurl=https://example.org/$basearch', after)

    def test_only_the_export_of_pinned_keys_reaches_dnf(self):
        src = os.path.join(self.tmp, 'one-plus-junk.asc')
        with open(self.one, encoding='ascii') as f, open(src, 'w', encoding='ascii') as g:
            g.write('junk before the key\n' + f.read() + 'junk after the key\n')
        r, _, has_key, d = self.run_pin(src, self.fa, self.REPO)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(has_key)
        with open(os.path.join(d, 'keys', 'browsevm-vendor.asc'), encoding='ascii') as f:
            got = f.read()
        self.assertNotIn('junk', got)
        self.assertTrue(got.startswith('-----BEGIN PGP PUBLIC KEY BLOCK-----'))

    def test_one_key_not_pinned_refuses_all(self):
        r, after, has_key, _ = self.run_pin(self.two, self.fa, self.REPO)
        self.assertEqual(r.returncode, 1)
        self.assertIn('MISMATCH', r.stdout)
        self.assertIn(f'not pinned: {self.fb}', r.stdout)
        self.assertFalse(has_key)
        self.assertIn('gpgkey=https://example.org/key.asc', after)

    def test_both_pinned(self):
        r, _, has_key, _ = self.run_pin(self.two, f'{self.fb} {self.fa}', self.REPO)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(has_key)

    def test_no_https_key_url(self):
        for text in ('[v]\nname=v\n', '[v]\ngpgkey=http://example.org/key.asc\n',
                     '[v]\ngpgkey=file:///tmp/key.asc\n'):
            r, _, has_key, _ = self.run_pin(self.one, self.fa, text)
            self.assertEqual(r.returncode, 1, text)
            self.assertIn('no https gpgkey', r.stdout)
            self.assertFalse(has_key)

    def test_download_failed(self):
        r, _, has_key, _ = self.run_pin(self.one, self.fa, self.REPO, curl_rc=22)
        self.assertEqual(r.returncode, 1)
        self.assertIn('not downloaded', r.stdout)
        self.assertFalse(has_key)

    def test_no_key_in_file(self):
        junk = os.path.join(self.tmp, 'junk.asc')
        with open(junk, 'w', encoding='ascii') as f:
            f.write('<html>not a key</html>\n')
        r, _, has_key, _ = self.run_pin(junk, self.fa, self.REPO)
        self.assertEqual(r.returncode, 1)
        self.assertIn('in the file: none', r.stdout)
        self.assertFalse(has_key)


class ImageFiles(unittest.TestCase):
    def test_fingerprints(self):
        mv, br = var('MULLVAD_FPRS'), var('BRAVE_FPRS')
        for f in mv + br:
            self.assertRegex(f, r'^[0-9A-F]{40}$')
        # mullvad.net "Verifying signatures"
        self.assertEqual(mv, ['A1198702FC3E0A09A9AE5B75D5A1D4F266DE8DDF'])
        self.assertEqual(len(set(br)), 4)
        self.assertIn('pin_key mullvad "$repo" "$MULLVAD_FPRS"', POST)
        self.assertIn('pin_key brave "$repo" "$BRAVE_FPRS"', POST)
        self.assertNotIn("grep -q '^gpgkey *= *https://'", POST)

    def test_gnupg_in_packages(self):
        pk = KSTEXT.split('%packages\n', 1)[1].split('%end', 1)[0].split()
        self.assertIn('gnupg2', pk)

    def test_brave_policies(self):
        p = json.loads(heredoc('POLICY'))
        self.assertEqual(p['DownloadRestrictions'], 3)
        self.assertEqual(p['RestoreOnStartup'], 5)
        self.assertEqual(p['DefaultJavaScriptJitSetting'], 2)
        self.assertEqual(p['ExtensionInstallBlocklist'], ['*'])

    def test_local_state_filter_lists(self):
        ls = json.loads(heredoc('LOCALSTATE'))
        rf = ls['brave']['ad_block']['regional_filters']
        want = {'67E792D4-AE03-4D1A-9EDE-80E01C81F9B8', 'E2FA7D98-0BD5-493E-8AF4-950604ADE9CB',
                '9FCEECEC-52B4-4487-8E57-8781E82C91D0', '7911A1CB-304E-4CDB-ABB3-E2A94A37E4DD',
                '690FF3B4-8B6B-4709-8505-FEC6643D7BD9'}
        self.assertEqual(set(rf), want)
        self.assertTrue(all(v == {'enabled': True} for v in rf.values()))
        # the report lists the same UUIDs (+ the default list)
        ab = re.search(r'^AB="(.*?)"$', heredoc('REPORT'), re.S | re.M).group(1).split()
        self.assertEqual({e.split(':')[1] for e in ab} - {'-'}, want)
        for e in ab:
            self.assertRegex(e.split(':')[2], r'^[a-p]{32}$')

    def test_report_reads_local_state_as_brave_writes_it(self):
        line = [l for l in heredoc('REPORT').splitlines() if 'grep -o "\\"$u\\"' in l][0]
        expr = line.split('st=', 1)[1]
        u = '7911A1CB-304E-4CDB-ABB3-E2A94A37E4DD'
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, 'Local State')
            for text, want in (
                    ('{"brave":{"ad_block":{"regional_filters":{"%s":{"enabled":true}}}}}' % u, 'true'),
                    ('{"brave":{"ad_block":{"regional_filters":{"%s":{"enabled":false}}}}}' % u, 'false'),
                    (heredoc('LOCALSTATE'), 'true'),
                    ('{}', '')):
                with open(f, 'w', encoding='ascii') as fh:
                    fh.write(text)
                r = subprocess.run(['bash', '-c', f'u="$1"; ls_f="$2"; st={expr}; echo "$st"',
                                    'test', u, f], capture_output=True, text=True, timeout=30,
                                   env=ENV)
                self.assertEqual(r.stdout.strip(), want, text)

    def test_guest_sysctl(self):
        got = dict(re.findall(r'^([a-z_.]+) = (\S+)$', heredoc('SYSCTL'), re.M))
        self.assertEqual(got, {
            'kernel.io_uring_disabled': '2', 'kernel.unprivileged_bpf_disabled': '1',
            'vm.unprivileged_userfaultfd': '0', 'kernel.kptr_restrict': '2',
            'kernel.dmesg_restrict': '1', 'kernel.kexec_load_disabled': '1',
            'kernel.yama.ptrace_scope': '2', 'kernel.sysrq': '0',
            'dev.tty.ldisc_autoload': '0'})
        rep = heredoc('REPORT')
        for k in got:
            self.assertIn(k, rep)
        self.assertNotIn('user.max_user_namespaces', heredoc('SYSCTL'))

    def test_kernel_args(self):
        line = re.search(r'^bootloader .*--append="([^"]*)"', KSTEXT, re.M).group(1).split()
        for a in ('slab_nomerge', 'init_on_alloc=1', 'init_on_free=1', 'page_alloc.shuffle=1',
                  'randomize_kstack_offset=on', 'debugfs=off', 'ipv6.disable=1',
                  'systemd.tty.term.console=dumb', 'systemd.tty.term.ttyS0=dumb'):
            self.assertIn(a, line)

    def test_cage_crash_limit_and_sebool(self):
        cage = re.search(r"cage@\.service <<'UNIT'\n(.*?)\nUNIT\n", POST, re.S).group(1)
        unit = cage.split('[Service]')[0]
        for l in ('StartLimitIntervalSec=300', 'StartLimitBurst=5',
                  'OnFailure=browsevm-crashloop.service',
                  'Requires=browsevm-sebool.service', 'After=browsevm-sebool.service'):
            self.assertIn(l + '\n', unit)
        # the poweroff is the crashloop unit's (not in a report run), not systemd's own
        self.assertNotIn('StartLimitAction', unit)
        sb = re.search(r"browsevm-sebool\.service <<'UNIT'\n(.*?)\nUNIT\n", POST, re.S).group(1)
        self.assertIn('ExecStart=/usr/sbin/setsebool user_exec_content off', sb)
        self.assertIn('Before=cage@tty1.service', sb)
        self.assertIn('systemctl enable browsevm-sebool.service', POST)

    def test_map_module_gives_map_never_execute(self):
        cil = heredoc('CIL')
        rules = re.findall(r'^\((allow \S+ \S+ \(file \(([a-z_ ]+)\)\))\)$', cil, re.M)
        self.assertEqual([r[0] for r in rules], ['allow user_t user_home_type (file (map))',
                                                 'allow user_t user_tmp_t (file (map))'])
        self.assertNotIn('execute', re.sub(r';.*', '', cil))
        self.assertIn('semodule -n -i /root/browsevm_map.cil', POST)
        self.assertIn('SEMODULE browsevm_map', heredoc('REPORT'))

    def run_crashloop(self, ttytype):
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, 'bin'))
            with open(os.path.join(d, 'bin', 'systemctl'), 'w', encoding='ascii') as f:
                f.write('#!/bin/sh\necho "systemctl $*" >> "$CALLS"\n')
            os.chmod(os.path.join(d, 'bin', 'systemctl'), 0o755)
            script = os.path.join(d, 'crashloop')
            with open(script, 'w', encoding='ascii') as f:
                f.write(heredoc('CRASH') + '\n')
            tt = os.path.join(d, 'type')
            if ttytype is not None:
                with open(tt, 'w', encoding='ascii') as f:
                    f.write(ttytype + '\n')
            calls = os.path.join(d, 'calls')
            r = subprocess.run(['bash', script], capture_output=True, text=True, timeout=30,
                               env=dict(ENV, PATH=os.path.join(d, 'bin') + ':/usr/bin:/bin',
                                        BROWSEVM_TTY_TYPE=tt, CALLS=calls))
            got = open(calls, encoding='ascii').read() if os.path.exists(calls) else ''
            return r, got

    def test_crashloop_powers_off_without_serial_port(self):
        for t in ('0', None):
            r, calls = self.run_crashloop(t)
            self.assertEqual(r.returncode, 0)
            self.assertEqual(calls, 'systemctl poweroff --no-block\n', t)

    def test_crashloop_keeps_a_report_run(self):
        r, calls = self.run_crashloop('4')   # 16550A: the report domain's serial port
        self.assertEqual(r.returncode, 0)
        self.assertEqual(calls, '')
        self.assertIn('report run, no poweroff', r.stdout)

    def run_select(self, oem, stale=False):
        with tempfile.TemporaryDirectory() as d:
            dmi = os.path.join(d, 'raw')
            with open(dmi, 'wb') as f:
                f.write(b'\x0b\x05\x2a\x00\x02' + b'\x00'.join(x.encode() for x in oem) + b'\x00\x00')
            run = os.path.join(d, 'run')
            os.mkdir(run)
            if stale:
                with open(os.path.join(run, 'browsevm-start-url'), 'w', encoding='ascii') as f:
                    f.write('https://old.example/\n')
            r = subprocess.run(['bash', '-c', heredoc('SELECT')], capture_output=True, text=True,
                               timeout=30, env=dict(ENV, BROWSEVM_DMI=dmi, BROWSEVM_RUN=run))
            self.assertEqual(r.returncode, 0, r.stderr)
            out = {}
            for name in ('browsevm-browser', 'browsevm-browser.env', 'browsevm-start-url'):
                path = os.path.join(run, name)
                if os.path.exists(path):
                    out[name] = open(path, encoding='ascii').read()
            return out

    def test_select_report_run_with_probes_opens_one_page(self):
        got = self.run_select(['browsevm-browser brave', 'browsevm-probe 192.0.2.1:53'])
        self.assertEqual(got['browsevm-browser'], 'brave\n')
        self.assertEqual(got['browsevm-browser.env'], 'BROWSEVM_BROWSER=brave\n')
        self.assertEqual(got['browsevm-start-url'], 'https://am.i.mullvad.net/\n')

    def test_select_normal_start_opens_no_page(self):
        got = self.run_select(['browsevm-browser brave'], stale=True)
        self.assertEqual(got['browsevm-browser'], 'brave\n')
        self.assertNotIn('browsevm-start-url', got)
        got = self.run_select(['something else'])
        self.assertEqual(got['browsevm-browser'], 'mullvad\n')
        self.assertNotIn('browsevm-start-url', got)

    def test_kiosk_passes_the_start_page_to_brave_only(self):
        k = heredoc('KIOSK')
        self.assertIn('u=$(cat /run/browsevm-start-url 2>/dev/null)', k)
        self.assertIn('--user-data-dir=/home/web/.browsevm/brave ${u:+"$u"}', k)
        self.assertEqual(k.count('browsevm-start-url'), 1)

    def test_report_waits_for_catalog_and_resources(self):
        ab = re.search(r'^AB="(.*?)"$', heredoc('REPORT'), re.S | re.M).group(1).split()
        ids = {e.split(':')[0]: e.split(':')[2] for e in ab}
        self.assertEqual(ids['catalog'], 'gkboaolpopklhgplhaaiboijnklogmbc')
        self.assertEqual(ids['resources'], 'mfddibmblmbccpadfndgakiopmmhebop')
        self.assertEqual(ids['default'], 'iodkpdagapdfkphljnddpjlldadblomo')

    def test_report_shows_the_kiosk_log(self):
        self.assertIn('journalctl -b -u cage@tty1.service', heredoc('REPORT'))

    def test_report_probes_rebind(self):
        self.assertIn('getent ahostsv4 10-0-0-1.sslip.io', heredoc('REPORT'))

    def test_report_shows_the_guest_firewall(self):
        # without IPv6 in the kernel the guest's firewalld must still run (zone drop)
        self.assertIn('echo "FIREWALLD $(systemctl is-active firewalld) zone', heredoc('REPORT'))


class BuildGood(unittest.TestCase):
    LINES = ['BROWSEVM: selinux module browsevm_map installed',
             'BROWSEVM: key mullvad pinned ok: X', 'BROWSEVM: key brave pinned ok: Y',
             'BROWSEVM: browser mullvad-browser-15.0-1.x86_64',
             'BROWSEVM: browser brave-browser-1.100.62-1.x86_64', 'BROWSEVM: post done']

    def good(self, lines):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, 'build.serial.log')
            with open(log, 'w', encoding='ascii') as f:
                f.write('\n'.join(lines) + '\n')
            code = 'source <(sed -n "/^build_good()/,/^}/p" "$1"); build_good "$2"'
            return subprocess.run(['bash', '-c', code, 'test', SH, log], timeout=30,
                                  env=ENV).returncode

    def test_all_lines(self):
        self.assertEqual(self.good(self.LINES), 0)

    def test_each_line_needed(self):
        for i in range(len(self.LINES)):
            self.assertEqual(self.good(self.LINES[:i] + self.LINES[i + 1:]), 1, self.LINES[i])

    def test_mismatch_is_not_good(self):
        lines = [l for l in self.LINES if 'key brave' not in l]
        lines.append('BROWSEVM: KEY brave MISMATCH: in the file: A; not pinned: A')
        self.assertEqual(self.good(lines), 1)


if __name__ == '__main__':
    unittest.main()

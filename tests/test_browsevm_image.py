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
        br = var('BRAVE_FPRS')
        for f in br:
            self.assertRegex(f, r'^[0-9A-F]{40}$')
        self.assertEqual(len(set(br)), 4)
        self.assertIn('pin_key brave "$repo" "$BRAVE_FPRS"', POST)
        # Mullvad Browser left the image (2026-12-11): no key, no repository, no install
        self.assertNotIn('MULLVAD_FPRS', KSTEXT)
        self.assertNotIn('pin_key mullvad', POST)
        self.assertNotIn('repository.mullvad.net', KSTEXT)
        self.assertNotIn('install mullvad-browser', POST)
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
            got = ''
            if os.path.exists(calls):
                with open(calls, encoding='ascii') as f:
                    got = f.read()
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
                    with open(path, encoding='ascii') as f:
                        out[name] = f.read()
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
        got = self.run_select(['browsevm-browser mullvad'])               # an old domain file
        self.assertEqual(got['browsevm-browser'], 'brave\n')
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


def report_functions():
    r = heredoc('REPORT')
    m = re.search(r'^# --- report functions.*?\n(.*?)^# --- end of report functions$', r, re.S | re.M)
    if not m:
        raise AssertionError('no report functions')
    return m.group(1)


class ReportFunctions(unittest.TestCase):
    """the report's list and renderer checks, run on made-up directories"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='bvr')
        self.addCleanup(shutil.rmtree, self.tmp)

    def bash(self, code, *args):
        r = subprocess.run(['bash', '-c', report_functions() + '\n' + code, '_', *args],
                           capture_output=True, text=True, timeout=30, env=ENV)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_component_dir_without_version_is_not_installed(self):
        # Chromium makes the component's directory when it registers it (before the
        # download): admin 125 saw the lists' directories, but no version yet
        c = os.path.join(self.tmp, 'iodkpdagapdfkphljnddpjlldadblomo')
        os.mkdir(c)
        self.assertEqual(self.bash('list_version "$1"', c), '')
        os.mkdir(os.path.join(c, '1.0.9'))            # being unpacked: no manifest yet
        self.assertEqual(self.bash('list_version "$1"', c), '')
        for v in ('1.0.9', '1.0.12'):
            os.makedirs(os.path.join(c, v), exist_ok=True)
            with open(os.path.join(c, v, 'manifest.json'), 'w', encoding='ascii') as f:
                f.write('{}')
        self.assertEqual(self.bash('list_version "$1"', c), '1.0.12')
        self.assertEqual(self.bash('list_version "$1"', os.path.join(self.tmp, 'nothing')), '')

    def proc(self, cmdline, maps=None, seccomp='2', nspid='864\t12\t1'):
        d = tempfile.mkdtemp(dir=self.tmp)
        with open(os.path.join(d, 'cmdline'), 'wb') as f:
            f.write(cmdline)
        with open(os.path.join(d, 'status'), 'w', encoding='ascii') as f:
            f.write(f'Name:\tbrave\nNoNewPrivs:\t1\nSeccomp:\t{seccomp}\nNSpid:\t{nspid}\n')
        if maps is not None:
            with open(os.path.join(d, 'maps'), 'w', encoding='ascii') as f:
                f.write(maps)
        return d

    LIB = '7f10000000-7f10100000 r-xp 00001000 fd:00 1234    /opt/brave.com/brave/brave\n'
    VDSO = '7ffd0000-7ffd2000 r-xp 00000000 00:00 0    [vdso]\n'
    HEAP = '1f000000-1f100000 rw-p 00000000 00:00 0\n'
    JIT = ('3a0000000000-3a0000040000 r-xp 00000000 00:00 0\n'
           '3a0000040000-3a0000080000 rwxp 00000000 00:00 0    [anon:v8]\n'
           '3b0000000000-3b0000040000 r-xp 00000000 00:01 77    /memfd:v8-code (deleted)\n'
           '3c0000000000-3c0000002000 rwxs 00000000 00:01 78    /dev/zero (deleted)\n')

    def line(self, d):
        return self.bash('renderer_line 864 "$1"', d)

    def test_zygote_child_command_line_is_one_string(self):
        # base::SetProcessTitleFromCommandLine: one string, switches joined by spaces
        cl = (b'/opt/brave.com/brave/brave --type=renderer --crashpad-handler-pid=7 '
              b'--lang=en-US --js-flags=--jitless --num-raster-threads=4 '
              b'--renderer-client-id=9\x00')
        l = self.line(self.proc(cl, self.LIB + self.VDSO + self.HEAP))
        self.assertRegex(l, r'^RENDERER pid 864 jitless yes seccomp 2 pidns-depth 2 nnp 1 '
                            r'exec-anon 0 cmdline \d+ js-flags --jitless$')

    def test_separate_arguments_too(self):
        cl = b'\x00'.join([b'/opt/brave.com/brave/brave', b'--type=renderer',
                           b'--js-flags=--jitless,--wasm-jitless', b'--lang=en-US']) + b'\x00'
        l = self.line(self.proc(cl, self.HEAP))
        self.assertIn(' jitless yes ', l)
        self.assertTrue(l.endswith(' js-flags --jitless,--wasm-jitless'))

    def test_jit_kept(self):
        for cl in (b'/opt/brave.com/brave/brave --type=renderer --lang=en-US\x00',
                   b'/opt/brave.com/brave/brave --type=renderer '
                   b'--js-flags=--disable-optimizing-compilers\x00',
                   b'/opt/brave.com/brave/brave --type=renderer --js-flags=--no-jitless\x00'):
            with self.subTest(cl=cl):
                l = self.line(self.proc(cl, self.LIB + self.JIT))
                self.assertIn(' jitless no ', l)
                self.assertIn(' exec-anon 4 ', l)

    def test_maps_not_readable(self):
        l = self.line(self.proc(b'x --type=renderer --js-flags=--jitless\x00'))
        self.assertIn(' exec-anon ? ', l)
        self.assertIn(' jitless yes ', l)

    def test_report_reads_the_line_it_prints(self):
        r = heredoc('REPORT')
        rd = [x.strip() for x in r.splitlines() if x.strip().startswith('read -r _ _ _ _ j ')]
        self.assertEqual(len(rd), 1)
        cl = b'b --type=renderer --js-flags=--jitless\x00'
        out = self.bash('l=$(renderer_line 864 "$1"); ' + rd[0] + '; echo "$j $sc $d $xa"',
                        self.proc(cl, self.HEAP, seccomp='2', nspid='864\t5'))
        self.assertEqual(out, 'yes 2 1 0')

    def test_report_uses_the_functions(self):
        r = heredoc('REPORT')
        # the old checks: per-NUL arguments (missed --js-flags), any directory (= registered)
        self.assertNotIn("tr '\\0' '\\n' < \"/proc/$p/cmdline\"", r)
        self.assertNotIn('[ -d "$BD/${e##*:}" ]', r)
        self.assertIn('l=$(renderer_line "$p")', r)
        self.assertIn('if [ -n "$(list_version "$BD/${e##*:}")" ]', r)
        self.assertIn('v=$(list_version "$BD/$c")', r)
        self.assertIn('for _ in $(seq 48); do', r)
        # only a report run with probes opens a page: no page, no lists to wait for
        self.assertIn('if [ "$B" = brave ] && [ -s /run/browsevm-start-url ]; then', r)
        self.assertIn('component ${v:-none} after ${AT[$n]:--} s baked ${bv:--}', r)
        self.assertIn('jitless-without-exec $njx', r)
        # the lists baked into the image: how many, and when the report first looked
        self.assertIn('MK=/usr/local/share/browsevm/brave-lists-baked', r)
        self.assertIn('echo "ADBLOCK-BAKED ${nb:-0} lists in the image, built ', r)
        self.assertIn('''echo "ADBLOCK-FIRST-CHECK ${T1:--} s after Brave's start"''', r)
        self.assertIn('if [ -n "$(list_version "$BD/${e##*:}")" ]; then AT[$n]=$now;', r)

    def test_baked_count_is_the_lists_only(self):
        """admin 129: ADBLOCK-BAKED 17 for 16 lists (the "built <date>" line counted)."""
        line = re.search(r'^ *nb=\$\(grep .*\)$', heredoc('REPORT'), re.M).group(0)
        with tempfile.TemporaryDirectory() as d:
            mk = os.path.join(d, 'baked')
            with open(mk, 'w', encoding='ascii') as f:
                f.write('built 2026-12-11\n' + ''.join(f'{c * 32} 1.0.{i}\n'
                                                       for i, c in enumerate('abcdefghijklmnop')))
            r = subprocess.run(['bash', '-c', line + '; echo "$nb"'], capture_output=True,
                               text=True, timeout=30, env=dict(ENV, MK=mk))
        self.assertEqual(r.stdout.strip(), '16', r.stderr)


FAKE_BRAVE = r'''#!/bin/bash
# a made-up Brave for bake_lists: registers components (directory first), then
# installs FAKE_IDS one after the other; the catalog names the lists of its catalog
for a; do case $a in --user-data-dir=*) d=${a#*=} ;; esac; done
trap 'exit 0' TERM
echo "fake brave: $*" >&2
for e in $FAKE_ALL; do mkdir -p "$d/$e"; done
sleep 0.3
[ -n "$FAKE_EXIT" ] && { echo "fake brave: gave up" >&2; exit 3; }
for e in $FAKE_IDS; do
  mkdir -p "$d/$e/1.0.1"
  echo '{"version": "1.0.1"}' > "$d/$e/1.0.1/manifest.json"
  echo "list $e" > "$d/$e/1.0.1/list.txt"
  if [ "$e" = gkboaolpopklhgplhaaiboijnklogmbc ]; then
    printf '[{"uuid": "x", "list_text_component": {"component_id": "%s"}},\n' iodkpdagapdfkphljnddpjlldadblomo > "$d/$e/1.0.1/list_catalog.json"
    printf '{"list_text_component": {"component_id":"%s"}}, {"list_text_component": {"component_id": "%s"}}]\n' \
      kihnoaefogbkmblfimmibknnmkllbhlf cdbbhgbmjhfnhnmgeddbliobbofkgdhe >> "$d/$e/1.0.1/list_catalog.json"
  fi
  sleep 0.1
done
# a newer default list, and a version still being unpacked (no manifest yet)
if [ -d "$d/iodkpdagapdfkphljnddpjlldadblomo/1.0.1" ]; then
  mkdir -p "$d/iodkpdagapdfkphljnddpjlldadblomo/1.0.12" "$d/iodkpdagapdfkphljnddpjlldadblomo/1.0.30"
  echo '{}' > "$d/iodkpdagapdfkphljnddpjlldadblomo/1.0.12/manifest.json"
fi
mkdir -p "$d/Default" && echo history > "$d/Default/History"
while :; do sleep 0.2; done
'''


class BakeLists(unittest.TestCase):
    """bake_lists of the kickstart, with a made-up Brave"""

    REQ = re.search(r'BAKE_REQ="([^"]*)"', POST).group(1).split()
    REQ_IDS = [e.split(':')[1] for e in REQ]
    PRIVACY = 'kihnoaefogbkmblfimmibknnmkllbhlf'     # in the catalog, a default list
    COOKIE = 'cdbbhgbmjhfnhnmgeddbliobbofkgdhe'      # in the catalog, never installed
    OTHER = 'afalakplffnnnlkncjhbmahjfjhmlkal'       # a component outside the catalog

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='bvb')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.brave = os.path.join(self.tmp, 'brave')
        with open(self.brave, 'w', encoding='ascii') as f:
            f.write(FAKE_BRAVE)
        os.chmod(self.brave, 0o755)
        self.bd = os.path.join(self.tmp, 'data')
        os.mkdir(self.bd)
        with open(os.path.join(self.bd, 'Local State'), 'w', encoding='ascii') as f:
            f.write('{"brave": {}}')
        self.mk = os.path.join(self.tmp, 'baked')

    def bake(self, ids, max_s=20, fake_exit=''):
        funcs = ''.join(re.search(r'^%s\(\) \{\n.*?\n\}\n' % n, POST, re.S | re.M).group(0)
                        for n in ('comp_version', 'comp_count', 'bake_lists'))
        req = re.search(r'^BAKE_REQ="[^"]*"\n', POST, re.M).group(0)
        code = ('say() { echo "BROWSEVM: $*"; }\n'
                'setpriv() { while [ "${1#--}" != "$1" ]; do shift; done; exec "$@"; }\n'
                + req + funcs + 'bake_lists "$1/warm" "$1/data" "$1/baked"\n')
        with __import__('socket').socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        everything = ' '.join(self.REQ_IDS + [self.PRIVACY, self.COOKIE, self.OTHER])
        env = dict(ENV, BAKE_BRAVE=self.brave, BAKE_MAX=str(max_s), BAKE_STEP='1',
                   BAKE_PORT=str(port), BAKE_USER='browsevm-no-such-user', BAKE_TTY='/dev/null',
                   FAKE_ALL=everything, FAKE_IDS=' '.join(ids), FAKE_EXIT=fake_exit)
        r = subprocess.run(['bash', '-c', code, 'test', self.tmp], capture_output=True,
                           text=True, timeout=120, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def baked(self):
        with open(self.mk, encoding='ascii') as f:
            lines = f.read().splitlines()
        self.assertRegex(lines[0], r'^built \d{4}-\d\d-\d\d$')
        return dict(l.split() for l in lines[1:])

    def test_all_lists_in(self):
        out = self.bake(self.REQ_IDS + [self.PRIVACY, self.OTHER])
        self.assertRegex(out, r'BROWSEVM: brave lists baked: 9 components, checked ones 8 of 8 \(\d+ s\)\n')
        b = self.baked()
        # the 8 checked lists + the catalog's privacy list; not the component outside the
        # catalog, not the catalog's list that never came
        self.assertEqual(set(b), set(self.REQ_IDS + [self.PRIVACY]))
        # the newest version with a manifest only
        self.assertEqual(b['iodkpdagapdfkphljnddpjlldadblomo'], '1.0.12')
        self.assertEqual(sorted(os.listdir(os.path.join(self.bd, 'iodkpdagapdfkphljnddpjlldadblomo'))), ['1.0.12'])
        for i in self.REQ_IDS:
            self.assertTrue(os.path.exists(os.path.join(self.bd, i, b[i], 'manifest.json')))
        self.assertFalse(os.path.exists(os.path.join(self.bd, self.OTHER)))
        self.assertFalse(os.path.exists(os.path.join(self.bd, 'Default')))
        # the warm run, its page and its log are gone; the Brave of the run is stopped
        for x in ('warm', 'warm.site', 'warm.log'):
            self.assertFalse(os.path.exists(os.path.join(self.tmp, x)), x)
        self.assertNotIn('bake log', out)
        p = subprocess.run(['pgrep', '-f', self.brave], capture_output=True, env=ENV)
        self.assertNotEqual(p.returncode, 0, 'fake brave still running')

    def test_a_list_missing(self):
        ids = [i for i in self.REQ_IDS if i != 'iodkpdagapdfkphljnddpjlldadblomo']
        out = self.bake(ids, max_s=4)
        self.assertIn('BROWSEVM: brave lists baked: 7 components, checked ones 7 of 8 (missing: default) (4 s)', out)
        self.assertIn('BROWSEVM: brave bake log: ', out)
        self.assertEqual(len(self.baked()), 7)

    def test_brave_ends_by_itself(self):
        out = self.bake(self.REQ_IDS, fake_exit='1')
        self.assertRegex(out, r'checked ones 0 of 8 \(missing: catalog resources default annoyances '
                              r'tracking-urls arabic social newsletter\), Brave ended by itself \(\d+ s\)')
        self.assertIn('BROWSEVM: brave bake log: fake brave: gave up', out)
        self.assertEqual(self.baked(), {})

    def test_bake_in_the_kickstart(self):
        # the lists the bake waits for = the lists the report checks
        ab = re.search(r'^AB="([^"]*)"', heredoc('REPORT'), re.M).group(1).split()
        self.assertEqual([tuple(e.split(':')) for e in self.REQ],
                         [(e.split(':')[0], e.split(':')[2]) for e in ab])
        # --no-sandbox only in the bake (chroot: no user namespaces), never in the kiosk
        self.assertEqual(KSTEXT.count('--no-sandbox'), 2)       # the comment + the bake
        self.assertNotIn('--no-sandbox', heredoc('KIOSK'))
        b = re.search(r'^bake_lists\(\) \{\n.*?\n\}\n', POST, re.S | re.M).group(0)
        self.assertIn('setpriv --reuid="$usr" --regid="$usr" --init-groups --reset-env \\\n'
                      '    "$bin" --headless --no-sandbox', b)
        self.assertIn('python3 -I -m http.server --bind 127.0.0.1 --directory "$ws" "$port"', b)
        self.assertIn('"http://127.0.0.1:$port/"', b)
        self.assertIn('if [ -x /opt/brave.com/brave/brave ] && command -v python3 > /dev/null && '
                      'command -v setpriv > /dev/null; then\n'
                      '  install -d -m 0755 /usr/local/share/browsevm\n'
                      '  bake_lists /home/web/.browsevm/warm "$BD" /usr/local/share/browsevm/brave-lists-baked\n', POST)
        # after the Local State seed (the warm run copies it), before the final relabel
        self.assertLess(POST.index('chmod 0600 "$BD/Local State"'), POST.index('  bake_lists /home/web'))
        self.assertLess(POST.index('  bake_lists /home/web'), POST.index('restorecon -RF /usr/local/sbin'))
        self.assertIn('/usr/local/share/browsevm /etc/systemd/system', POST)


class BuildGood(unittest.TestCase):
    LINES = ['BROWSEVM: selinux module browsevm_map installed',
             'BROWSEVM: key brave pinned ok: Y',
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


class BraveOnly(unittest.TestCase):
    """Mullvad Browser left the image (2026-12-11): Brave is the only browser everywhere."""

    def read(self, name):
        with open(os.path.join(ROOT, 'browsevm', name), encoding='ascii') as f:
            return f.read()

    def test_kiosk_starts_brave_only(self):
        k = heredoc('KIOSK')
        self.assertNotIn('mullvad', k.lower())
        self.assertIn('brave-browser ', k)
        self.assertNotIn('MOZ_', k)

    def test_report_mentions_the_vpn_check_only(self):
        r = heredoc('REPORT')
        left = re.sub(r'am\.i\.mullvad\.net|mullvad-check|Mullvad disconnect', '', r)
        self.assertNotIn('mullvad', left.lower())
        self.assertIn("BP='brave.com/brave/brave'", r)

    def test_build_shows_the_old_browser_is_gone(self):
        self.assertRegex(POST, r'for p in cage brave-browser mullvad-browser ')
        self.assertNotIn('dnf -y install mullvad-browser', POST)
        self.assertNotIn('.browsevm/profile', POST)

    def test_units_polkit_domain_launcher(self):
        rules = self.read('60-browsevm.rules')
        self.assertIn('unit != "browsevm@brave.service"', rules)
        self.assertNotIn('mullvad', rules.lower())
        self.assertIn('<entry>browsevm-browser brave</entry>', self.read('domain.xml'))
        self.assertIn('BROWSERS=(brave) ', self.read('browsevm-ctl.sh'))
        view = self.read('browsevm-view.sh')
        self.assertNotIn('browsevm@mullvad', view)
        self.assertIn('usage: browsevm [brave]', view)
        self.assertFalse(os.path.exists(os.path.join(ROOT, 'browsevm', 'browsevm.desktop')))

    def test_install_removes_the_old_launcher(self):
        sh = self.read('browsevm.sh')
        inst = re.search(r'^cmd_install\(\) \{\n(.*?)^\}', sh, re.S | re.M).group(1)
        self.assertNotRegex(inst, r'"\$HERE/browsevm\.desktop"')
        self.assertIn('rm -f /usr/local/share/applications/browsevm.desktop', inst)
        self.assertIn('UNITS=(browsevm@brave.service)', sh)
        self.assertNotIn('MULLVAD_REPO', sh)
        rep = re.search(r'^cmd_report\(\) \{\n(.*?)^\}', sh, re.S | re.M).group(1)
        self.assertIn('[[ $b == brave ]] || die', rep)

    def test_no_loop_over_one_word(self):
        """ShellCheck SC2043 (a loop that runs once; the CI's lint fails on it): left by
        the removal in browsevm-view.sh, 2026-12-11. ShellCheck is not in every test
        sandbox: this one pattern is checked here too."""
        for name in sorted(os.listdir(os.path.join(ROOT, 'browsevm'))):
            if not name.endswith('.sh'):
                continue
            for n, line in enumerate(self.read(name).splitlines(), 1):
                m = re.match(r'\s*for \w+ in ([^;]*); do', line)
                if m:
                    words = m.group(1).split()
                    self.assertFalse(len(words) == 1 and not re.search(r'[$*?{\[]', words[0]),
                                     f'{name}:{n}: {line.strip()}')


if __name__ == '__main__':
    unittest.main()

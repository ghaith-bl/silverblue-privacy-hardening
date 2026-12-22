#
# tests for the polkit allow list (polkit/*.rules, section polkit) and harden-check's polkit
# check. The rules run in node when it is there (skipped otherwise; polkitd itself uses
# duktape), the section and the check on temp folders. No root.
#
#   python3 -I -B -m unittest discover -s tests
#
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(HERE, 'harden-workstation.sh')
EARLY = os.path.join(HERE, 'polkit', '10-local-allowlist.rules')
LATE = os.path.join(HERE, 'polkit', 'zz-local-deny.rules')
LAUNCH = os.path.join(HERE, 'browsevm', '60-browsevm.rules')
UNITS = 'org.freedesktop.systemd1.manage-units'

NODE = shutil.which('node')         # before harden-check sets its own PATH

_l = importlib.machinery.SourceFileLoader('harden_check_pk', os.path.join(HERE, 'integrity', 'harden-check'))
hc = importlib.util.module_from_spec(importlib.util.spec_from_loader('harden_check_pk', _l))
_l.exec_module(hc)

JS = """
const vm = require('vm'), fs = require('fs'), inp = JSON.parse(fs.readFileSync(0));
const rules = [], polkit = {Result: {NO: 'no', YES: 'yes', AUTH_ADMIN: 'auth_admin',
  NOT_HANDLED: null}, addRule: f => rules.push(f), log: () => {}};
const ctx = vm.createContext({polkit});
inp.files.forEach(t => vm.runInContext(t, ctx));
console.log(JSON.stringify(inp.cases.map(c => {
  const a = {id: c.id, lookup: k => (c.d || {})[k]};
  const s = {user: c.user, local: c.local, active: c.active, pid: 1,
             isInGroup: g => (c.groups || []).includes(g)};
  for (const r of rules) { const v = r(a, s); if (v) return v; }
  return 'default';
})));
"""


def read(path):
    with open(path, encoding='ascii') as f:
        return f.read()


def case(aid, user='dora', local=True, active=True, groups=(), **d):
    return dict(id=aid, user=user, local=local, active=active, groups=list(groups),
                d={k.replace('_', '.') if k == 'polkit_message' else k: v for k, v in d.items()})


@unittest.skipUnless(NODE, 'no node')
class Rules(unittest.TestCase):
    def ask(self, *cases):
        files = [read(EARLY).replace('@DAILY@', 'dora'), read(LAUNCH).replace('@USER@', 'dora'),
                 read(LATE).replace('@DAILY@', 'dora')]
        r = subprocess.run([NODE, '-e', JS], capture_output=True, text=True,
                           input=json.dumps({'files': files, 'cases': cases}), timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)

    def test_daily(self):
        mount = 'org.freedesktop.udisks2.filesystem-mount'
        self.assertEqual(self.ask(
            case(mount), case(mount, active=False), case(mount, local=False),
            case('org.freedesktop.udisks2.loop-setup'), case('org.freedesktop.policykit.exec'),
            case('org.example.new-action'),
            case('org.freedesktop.login1.power-off-multiple-sessions')),
            ['yes', 'no', 'no', 'no', 'no', 'no', 'no'])

    def test_daily_other_console_in_front(self):
        """the desktop's sleep locks and the network keep working behind a text console"""
        self.assertEqual(self.ask(
            case('org.freedesktop.login1.inhibit-delay-sleep', local=False, active=False),
            case('org.freedesktop.login1.inhibit-handle-lid-switch', active=False),
            case('org.freedesktop.login1.inhibit-handle-lid-switch', local=False, active=False)),
            ['yes', 'yes', 'no'])

    def test_units(self):
        u = 'browsevm@brave.service'
        self.assertEqual(self.ask(
            case(UNITS, unit=u, verb='start'), case(UNITS, unit=u, verb='stop', active=False),
            case(UNITS, unit=u, verb='restart'), case(UNITS, unit='sshd.service', verb='start'),
            case(UNITS, unit=u, verb='start',
                 polkit_message="Authentication is required to start transient unit '$(unit)'.")),
            ['yes', 'yes', 'no', 'no', 'no'])

    def test_wheel_and_others(self):
        self.assertEqual(self.ask(
            case('org.projectatomic.rpmostree1.upgrade', user='adam', groups=['wheel']),
            case('org.fedoraproject.FirewallD1.info', user='adam', groups=['wheel']),
            case('org.freedesktop.login1.reboot', user='greeter')),
            ['auth_admin', 'auth_admin', 'default'])


class Files(unittest.TestCase):
    def test_lists(self):
        ids = re.findall(r'^    "([^"]+)"', read(EARLY), re.M)
        self.assertGreater(len(ids), 50)
        self.assertEqual(len(ids), len(set(ids)))
        for bad in ('loop-setup', 'udisks2.modify-', 'policykit.exec', 'manage-unit', 'self-linger',
                    'multiple-sessions', 'settings.modify', 'app-install', 'modify-repo',
                    'boot-loader', 'firmware-setup'):
            self.assertFalse([i for i in ids if bad in i], bad)

    def test_newer_and_older_names(self):
        """brightness and the power mode: GNOME / tuned-ppd changed the action names"""
        ids = re.findall(r'^    "([^"]+)"', read(EARLY), re.M)
        self.assertIn('org.gnome.mutter.backlight-helper', ids)
        self.assertIn('org.gnome.settings-daemon.plugins.power.backlight-helper', ids)
        for verb in ('switch', 'hold', 'release'):
            for p in ('net.hadess.PowerProfiles', 'org.freedesktop.UPower.PowerProfiles'):
                self.assertIn(f'{p}.{verb}-profile', ids)

    def test_first_and_last(self):
        names = ['org.freedesktop.a.rules', '49-x.rules', '50-default.rules', 'systemd-y.rules',
                 os.path.basename(EARLY), os.path.basename(LATE)]
        self.assertEqual((sorted(names)[0], sorted(names)[-1]),
                         (os.path.basename(EARLY), os.path.basename(LATE)))

    def section(self, wheel):
        with tempfile.TemporaryDirectory() as d:
            code = (f'source "$1"; BACKUP_ROOT={d}/bk; CHANGE_LOG={d}/ch; : > {d}/ch\n'
                    f'restorecon() {{ :; }}; id() {{ [[ " {wheel} " == *" $2 "* ]] && echo x wheel || echo x; }}\n'
                    'ADMIN_USER=adam DAILY_USER=dora\n'
                    f'eval "$(declare -f sec_polkit | sed "s|/etc/polkit-1/rules.d|{d}/r|")"; sec_polkit')
            r = subprocess.run(['bash', '-c', code, 'x', SCRIPT], capture_output=True, text=True, timeout=60)
            got = {n: read(f'{d}/r/{n}') for n in os.listdir(f'{d}/r')} if os.path.isdir(f'{d}/r') else {}
        return r.stdout + r.stderr, got

    def test_section(self):
        out, got = self.section('adam')
        self.assertEqual(sorted(got), ['10-local-allowlist.rules', 'zz-local-deny.rules'], out)
        for t in got.values():
            self.assertIn('"dora"', t)
            self.assertNotIn('@DAILY@', t)

    def test_section_refuses(self):
        for wheel in ('', 'dora', 'adam dora'):
            out, got = self.section(wheel)
            self.assertEqual(got, {}, wheel)
            self.assertIn('skipped', out)


POLICY = """<policyconfig><action id="org.example.a"><description>x</description>
<defaults><allow_any>no</allow_any><allow_inactive>no</allow_inactive><allow_active>%s</allow_active></defaults>
</action></policyconfig>"""


class Check(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        os.mkdir(self.d + '/r')
        os.mkdir(self.d + '/a')
        new = dict(STATE=self.d, POLKIT_RULES=(self.d + '/none', self.d + '/r'), POLKIT_ACTIONS=(self.d + '/a',),
                   POLKIT_ACCEPTED=self.d + '/acc', POLKIT_OWNER=os.getuid(), ask_line=lambda p: 'y')
        for k, v in new.items():
            self.addCleanup(setattr, hc, k, getattr(hc, k))
            setattr(hc, k, v)
        self.put('r/50-x.rules', 'one')
        self.put('a/x.policy', POLICY % 'auth_admin')

    def put(self, name, text, mode=0o644):
        with open(os.path.join(self.d, name), 'w') as f:
            f.write(text)
        os.chmod(os.path.join(self.d, name), mode)

    def test_flow(self):
        self.assertEqual(hc.check_polkit().status, 'fail')          # never accepted
        self.assertEqual(hc.do_accept_polkit(), 0)
        self.assertEqual(hc.check_polkit().summary, '1 rules files, 1 actions as accepted')
        self.put('a/x.policy', (POLICY % 'auth_admin').replace('>x<', '>translated<'))
        self.assertEqual(hc.check_polkit().status, 'pass')
        self.put('a/x.policy', POLICY % 'yes')
        self.put('r/60-new.rules', 'two')
        c = hc.check_polkit()
        self.assertEqual(c.status, 'fail')
        self.assertIn('~ action org.example.a: no no auth_admin -> no no yes', c.items)
        self.assertTrue([i for i in c.items if i.startswith('+ rule ') and i.endswith('60-new.rules')])
        hc.ask_line = lambda p: 'n'
        self.assertEqual(hc.do_accept_polkit(), 1)
        self.assertEqual(hc.check_polkit().status, 'fail')

    def test_writable_or_broken_file(self):
        hc.do_accept_polkit()
        self.put('r/50-x.rules', 'one', 0o666)
        self.assertEqual(hc.check_polkit().status, 'fail')
        self.assertEqual(hc.do_accept_polkit(), 1)
        self.put('r/50-x.rules', 'one')
        self.put('a/x.policy', '<policyconfig>')
        self.assertEqual(hc.check_polkit().status, 'fail')


if __name__ == '__main__':
    unittest.main()

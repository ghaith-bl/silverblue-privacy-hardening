#
# tests for the boot part of the firewall (stdlib + bash, no root, no nft, no systemd):
# hostfw.sh boot mode (missing / invalid file = enforce, never observe) and a failed nft =
# failed unit; the NetworkManager drop-in (needs hostfw.service, removed first on
# uninstall); harden-workstation.sh mullvad_early_block (enabled, never started).
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import subprocess
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOSTFW = os.path.join(REPO, 'firewall', 'hostfw.sh')
DROPIN = os.path.join(REPO, 'firewall', 'networkmanager-hostfw.conf')
HARDEN = os.path.join(REPO, 'harden-workstation.sh')
ENV = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin'}
CUT = (r'/^T=/p; /^log()/p; /^die()/p; /^boot_mode()/,/^}/p; '
       r'/^noscope_set_mode()/,/^}/p; /^cmd_boot()/,/^}/p')
REJECT = 'add rule inet hostfw enforce reject with icmpx admin-prohibited'


def bash(code, *args):
    return subprocess.run(['bash', '-c', code, 'test', *args], capture_output=True,
                          text=True, timeout=30, env=ENV)


def read(path):
    with open(path, encoding='ascii') as f:
        return f.read()


class BootMode(unittest.TestCase):
    def boot(self, mode, nft='echo "$*" >> "$D/nft"'):
        """cmd_boot with a stand-in nft; (rc, nft calls, output)"""
        with tempfile.TemporaryDirectory() as d:
            if mode is not None:
                with open(os.path.join(d, 'mode'), 'w', encoding='ascii') as f:
                    f.write(mode)
            r = bash(f'''set -euo pipefail
                D=$2; ETC_DIR=$D; MODE_FILE=$D/mode; NOSCOPE_FILE=$D/noscope; NFT=fake
                source <(sed -n '{CUT}' "$1")
                need_root() {{ :; }}; noscope_refill() {{ :; }}; cmd_sync() {{ return 1; }}
                fake() {{ {nft}; }}
                cmd_boot''', HOSTFW, d)
            f = os.path.join(d, 'nft')
            calls = read(f).splitlines() if os.path.exists(f) else []
        return r.returncode, calls, r.stdout + r.stderr

    def test_saved_modes(self):
        rc, calls, out = self.boot('enforce\n')
        self.assertEqual((rc, REJECT in calls), (0, True), out)
        self.assertNotIn('WARNING', out)
        rc, calls, out = self.boot('observe\n')
        self.assertEqual((rc, REJECT in calls), (0, False), out)

    def test_missing_or_invalid_is_enforce(self):
        for mode in (None, '', '\n', 'enforced\n', 'off\n', 'observe observe\n'):
            with self.subTest(mode=mode):
                rc, calls, out = self.boot(mode)
                self.assertEqual((rc, REJECT in calls), (0, True), out)
                self.assertIn('WARNING', out)
                self.assertIn('boot: mode enforce', out)

    def test_nft_failure_fails_the_unit(self):
        for nft in ('return 1', '[[ $* != *"enforce reject"* ]]'):
            with self.subTest(nft=nft):
                self.assertNotEqual(self.boot('enforce\n', nft)[0], 0)


class Dropin(unittest.TestCase):
    def test_requires_and_after(self):
        lines = [l for l in read(DROPIN).splitlines() if l and not l.startswith('#')]
        self.assertEqual(lines, ['[Unit]', 'Requires=hostfw.service', 'After=hostfw.service'])

    def test_uninstall_removes_it_before_the_unit(self):
        body = bash("sed -n '/^cmd_uninstall()/,/^}/p' \"$1\"", HOSTFW).stdout
        drop, reload = body.index('rm -f "$NM_DROPIN_DST"'), body.index('daemon-reload')
        self.assertLess(drop, reload)
        self.assertLess(reload, body.index('systemctl disable'))
        self.assertLess(reload, body.index('"$UNIT_DST"'))

    def test_install_writes_it(self):
        body = bash("sed -n '/^cmd_install()/,/^}/p' \"$1\"", HOSTFW).stdout
        self.assertLess(body.index('"$NM_DROPIN_DST"'), body.index('daemon-reload'))


class EarlyBlock(unittest.TestCase):
    def run_block(self, exists, state):
        with tempfile.TemporaryDirectory() as d:
            r = bash(f'''source "$1"; D=$2; BACKUP_ROOT=$D/bk; MULLVAD_EARLY_DROPIN=$D/once.conf
                unit_exists() {{ {exists}; }}
                systemctl() {{ if [[ $1 == is-enabled ]]; then echo {state}; else echo "$*" >> "$D/calls"; fi; }}
                mullvad_early_block''', HARDEN, d)
            files = {n: read(os.path.join(d, n)) for n in ('calls', 'once.conf')
                     if os.path.exists(os.path.join(d, n))}
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return files

    def test_enabled_never_started(self):
        f = self.run_block('true', 'disabled')
        self.assertEqual(f['calls'].splitlines(),
                         ['daemon-reload', 'enable mullvad-early-boot-blocking.service'])
        self.assertIn('\nRemainAfterExit=yes\n', f['once.conf'])

    def test_already_enabled(self):
        self.assertEqual(self.run_block('true', 'enabled')['calls'], 'daemon-reload\n')

    def test_no_unit(self):
        self.assertEqual(self.run_block('false', 'disabled'), {})


if __name__ == '__main__':
    unittest.main()

#
# tests for firewall/hostfw.sh local_cmds (stdlib + bash, no root, no nft): what a
# /etc/hostfw/local.conf turns into. vpn_dns4 / vpn_api4 are required and flushed first;
# optional vm_iso_bridge names go into if_vm and if_vm_iso (never flushed). Any bad line =
# nothing at all (exit 1, empty output). The function is cut out of the script.
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import subprocess
import tempfile
import unittest

HOSTFW = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      'firewall', 'hostfw.sh')
CUT = (r'/^T=/p; /^LOCAL_SETS=/p; /^LOCAL_BRIDGE_KEY=/p; /^IFNAME_RE=/p; /^IP4_RE=/p; '
       r'/^WG_IFACES=/p; /^log()/p; /^local_cmds()/,/^}/p')
BASE = 'vpn_dns4 192.0.2.53\nvpn_api4 198.51.100.7\n'
FLUSH = ['flush set inet hostfw vpn_dns4', 'flush set inet hostfw vpn_api4']


def cmds(text):
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, 'local.conf')
        with open(f, 'w', encoding='ascii') as fh:
            fh.write(text)
        code = f'source <(sed -n "{CUT}" "$1"); local_cmds "$2"'
        r = subprocess.run(['bash', '-c', code, 'test', HOSTFW, f], capture_output=True,
                           text=True, timeout=30, env={'PATH': '/usr/bin:/bin'})
    return r.returncode, r.stdout.split('\n')[:-1]


def bridge_lines(name):
    return ['add element inet hostfw if_vm { "%s" }' % name,
            'add element inet hostfw if_vm_iso { "%s" }' % name]


class LocalConf(unittest.TestCase):
    def test_addresses_only(self):
        rc, out = cmds(BASE)
        self.assertEqual(rc, 0)
        self.assertEqual(out, FLUSH + ['add element inet hostfw vpn_dns4 { 192.0.2.53 }',
                                       'add element inet hostfw vpn_api4 { 198.51.100.7 }'])

    def test_one_bridge_into_both_sets(self):
        rc, out = cmds(BASE + 'vm_iso_bridge virbr-x2\n')
        self.assertEqual(rc, 0)
        self.assertEqual(out[-2:], bridge_lines('virbr-x2'))

    def test_two_bridges_comment_after(self):
        rc, out = cmds('vm_iso_bridge virbr-a, virbr-b   # two networks\n' + BASE)
        self.assertEqual(rc, 0)
        self.assertEqual([l for l in out if 'if_vm' in l],
                         bridge_lines('virbr-a') + bridge_lines('virbr-b'))

    def test_bridge_sets_never_flushed(self):
        rc, out = cmds(BASE + 'vm_iso_bridge virbr-x2\n')
        self.assertEqual(rc, 0)
        self.assertFalse([l for l in out if l.startswith('flush') and 'if_vm' in l])

    def test_bad_bridge_names_refuse_the_whole_file(self):
        for bad in ('bad!name', 'a' * 16, 'lo', 'wg0-mullvad', 'x"y'):
            with self.subTest(bad=bad):
                self.assertEqual(cmds(BASE + 'vm_iso_bridge %s\n' % bad), (1, []))

    def test_bridge_key_without_names(self):
        self.assertEqual(cmds(BASE + 'vm_iso_bridge\n'), (1, []))

    def test_bridge_does_not_replace_a_required_set(self):
        self.assertEqual(cmds('vpn_dns4 192.0.2.53\nvm_iso_bridge virbr-x2\n'), (1, []))

    def test_unknown_key(self):
        self.assertEqual(cmds(BASE + 'vm_bridge virbr-x2\n'), (1, []))


if __name__ == '__main__':
    unittest.main()

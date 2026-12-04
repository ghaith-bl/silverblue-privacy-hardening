#
# tests for firewall/hostfw.sh uplink_gateways (stdlib + bash, no root, no nft): which
# default routes give a router4 address. The functions are cut out of the script and run
# with a fake `ip` first in PATH.
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import subprocess
import tempfile
import unittest

HOSTFW = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      'firewall', 'hostfw.sh')
CUT = r'/^IP4_RE=/p; /^is_excluded_if()/,/^}/p; /^uplink_gateways()/,/^}/p'


class UplinkGateways(unittest.TestCase):
    def gateways(self, routes):
        with tempfile.TemporaryDirectory() as d:
            ip = os.path.join(d, 'ip')
            with open(ip, 'w', encoding='ascii') as f:
                f.write('#!/bin/bash\nprintf "%s" "$ROUTES"\n')
            os.chmod(ip, 0o755)
            code = f'source <(sed -n "{CUT}" "$1"); WG_IFACES="wg0-mullvad"; uplink_gateways'
            r = subprocess.run(['bash', '-c', code, 'test', HOSTFW], capture_output=True,
                               text=True, timeout=30,
                               env={'PATH': d + ':/usr/bin:/bin', 'ROUTES': routes})
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.split('\n')[:-1]

    def test_ipv4_next_hop(self):
        self.assertEqual(self.gateways('default via 192.0.2.1 dev wlx0 proto dhcp\n'),
                         ['wlx0 192.0.2.1'])

    def test_ipv6_next_hop_skipped(self):
        routes = ('default via inet6 fe80::1 dev eth9 proto static\n'
                  'default via 192.0.2.1 dev wlx0 proto dhcp\n')
        self.assertEqual(self.gateways(routes), ['wlx0 192.0.2.1'])

    def test_tunnel_and_no_next_hop_skipped(self):
        routes = ('default dev wg0-mullvad proto static\n'
                  'default via 198.51.100.1 dev wg0-mullvad\n')
        self.assertEqual(self.gateways(routes), [])

    def test_not_an_address_skipped(self):
        self.assertEqual(self.gateways('default via 300.1.1.1 dev wlx0\n'), [])


if __name__ == '__main__':
    unittest.main()

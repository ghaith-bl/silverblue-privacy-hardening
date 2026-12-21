#
# tests for firewall/hostfw.nft, chain forward (text only, no nft, no root): the browsing
# VM's bridge (if_vm_iso) is decided before any established flow is let through, so a
# flow that began in the tunnel never leaves another way; nothing to private addresses
# inside the tunnel; no IPv6.
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import re
import unittest

NFT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   'firewall', 'hostfw.nft')


def chain(name):
    """The rule lines of one chain: no comments, no blank lines, no hook line."""
    out, inside = [], False
    with open(NFT, encoding='ascii') as f:
        for line in f:
            s = line.strip()
            if re.match(r'chain ' + name + r' \{$', s):
                inside = True
                continue
            if inside and s == '}':
                return out
            if inside and s and not s.startswith('#') and not s.startswith('type '):
                out.append(s)
    raise AssertionError('no chain ' + name + ' in ' + NFT)


class ForwardIsolatedBridge(unittest.TestCase):
    def setUp(self):
        self.rules = chain('forward')

    def index(self, text):
        for i, r in enumerate(self.rules):
            if r.startswith(text):
                return i
        self.fail('no rule starting with: ' + text)

    def test_isolated_rules_before_established(self):
        est = self.index('ct state established,related accept')
        for r in ('iifname @if_vm_iso oifname != @if_vpn goto deny_fwd_vm_lan',
                  'oifname @if_vm_iso iifname != @if_vpn goto deny_fwd_vm_lan',
                  'iifname @if_vm_iso meta nfproto ipv6 goto deny_fwd_vm_lan',
                  'iifname @if_vm_iso ip daddr @lan4 goto deny_fwd_vm_lan'):
            self.assertLess(self.index(r), est, r)

    def test_nothing_accepted_before_the_isolated_rules(self):
        first = self.index('iifname @if_vm_iso oifname != @if_vpn')
        for r in self.rules[:first]:
            self.assertNotIn('accept', r)

    def test_split_mark_rejected_first(self):
        """A VM flow with the split tunneling mark goes to the uplink (Mullvad's route
        rules): rejected before anything else, in every mode (no jump enforce)."""
        self.assertEqual(self.index('iifname @if_vm ct mark 0x00000f41 goto deny_fwd_vm_split'), 0)
        self.assertEqual(self.index('oifname @if_vm ct mark 0x00000f41 goto deny_fwd_vm_split'), 1)
        rules = chain('deny_fwd_vm_split')
        self.assertNotIn('jump enforce', rules)
        self.assertNotIn('accept', ' '.join(rules))
        self.assertEqual(rules[-1], 'reject with icmpx admin-prohibited')
        self.assertIn('meta l4proto tcp reject with tcp reset', rules)

    def test_mss_clamp_before_accept(self):
        mss = self.index('iifname @if_vm oifname @if_vpn tcp flags syn / syn,rst')
        self.assertIn('tcp option maxseg size set rt mtu', self.rules[mss])
        self.assertLess(mss, self.index('ct state established,related accept'))
        # the reply side too: the host's "fragmentation needed" never reaches a VM
        back = self.index('iifname @if_vpn oifname @if_vm tcp flags syn,ack / syn,ack,rst')
        self.assertIn('tcp option maxseg size set 1240', self.rules[back])
        self.assertLess(back, self.index('ct state established,related accept'))

    def test_tunnel_accept_after_private_deny(self):
        self.assertLess(self.index('iifname @if_vm_iso ip daddr @lan4'),
                        self.index('iifname @if_vm oifname @if_vpn accept'))

    def test_lan4_holds_the_vpn_internal_ranges(self):
        with open(NFT, encoding='ascii') as f:
            text = f.read()
        m = re.search(r'set lan4 \{.*?elements = \{([^}]*)\}', text, re.S)
        self.assertIsNotNone(m)
        for net in ('10.0.0.0/8', '100.64.0.0/10', '172.16.0.0/12', '192.168.0.0/16'):
            self.assertIn(net, m.group(1))


if __name__ == '__main__':
    unittest.main()

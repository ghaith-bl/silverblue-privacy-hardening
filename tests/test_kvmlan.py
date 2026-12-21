#
# tests for harden-workstation.sh section kvmlan (text only, no nft, no root): only a new
# host <-> VM connection gets the split tunneling mark (never a forwarded VM flow through
# the host's ICMP errors / resets about it), and VM internet is routed to the tunnel only.
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import re
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      'harden-workstation.sh')


def section():
    with open(SCRIPT, encoding='ascii') as f:
        text = f.read()
    m = re.search(r'^sec_kvmlan\(\) \{\n(.*?)\n^sec_', text, re.S | re.M)
    if not m:
        raise AssertionError('no sec_kvmlan in ' + SCRIPT)
    return m.group(1)


def heredoc(body, var):
    m = re.search(var + r"=\$\(cat <<'?EOF'?\n(.*?)\nEOF\n", body, re.S)
    if not m:
        raise AssertionError('no heredoc ' + var)
    return m.group(1)


class KvmlanMarks(unittest.TestCase):
    def setUp(self):
        self.rules = heredoc(section(), 'rules')

    def test_ct_mark_only_on_new(self):
        for line in self.rules.splitlines():
            if 'ct mark set' in line:
                self.assertIn('ct state new ct mark set 0x00000f41', line)

    def test_packet_mark_from_ct_mark(self):
        for line in self.rules.splitlines():
            if 'meta mark set' in line:
                self.assertIn('ct mark 0x00000f41 meta mark set 0x6d6f6c65', line)
                self.assertNotIn('ct mark set', line)

    def test_both_hooks(self):
        self.assertEqual(self.rules.count('ct state new ct mark set'), 2)
        self.assertIn('hook input priority -100', self.rules)
        self.assertIn('hook output priority -100', self.rules)


class KvmlanRoute(unittest.TestCase):
    def setUp(self):
        body = section()
        self.route = heredoc(body, 'route_text')
        self.unit = heredoc(body, 'unit_text')

    def test_rule_order(self):
        add = re.findall(r'\$IP -4 rule add pref (\d+) iif "\$br" (.*?) \|\|', self.route)
        self.assertEqual(add, [('32700', 'lookup main suppress_prefixlength 0'),
                               ('32701', 'lookup $TABLE'),
                               ('32702', 'unreachable')])
        self.assertIn('TABLE=1836018789', self.route)
        self.assertEqual(int('0x6d6f6c65', 16), 1836018789)

    def test_before_mullvad_rules(self):
        for pref in re.findall(r'pref (\d+)', self.route):
            self.assertLess(int(pref), 32764)

    def test_ipv6_unreachable(self):
        self.assertIn('$IP -6 rule add pref 32702 iif "$br" unreachable', self.route)

    def test_unit_runs_it(self):
        self.assertIn('ExecStart=$route up ${MULLVAD_VM_BRIDGES[*]}', self.unit)
        self.assertIn('ExecReload=$route up ${MULLVAD_VM_BRIDGES[*]}', self.unit)
        self.assertIn('ExecStop=-$route down', self.unit)


if __name__ == '__main__':
    unittest.main()

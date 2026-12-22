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
        self.assertEqual(add, [('32701', 'lookup $TABLE'),
                               ('32702', 'unreachable')])

    def test_no_rule_mullvad_takes_for_its_own(self):
        """Mullvad deletes routing rules by attributes (talpid-routing linux.rs
        clear_routing_rules): table main + suppress_prefixlength 0, or an inverted
        fwmark rule. A rule of ours like that was deleted at a reconnect (2026-12-21)."""
        code = [l for l in self.route.splitlines() if not l.lstrip().startswith('#')]
        for line in code:
            self.assertNotIn('suppress_prefixlength', line)
            self.assertNotIn('fwmark', line)
            self.assertNotIn('lookup main', line)

    def test_clear_only_iif_rules(self):
        """down / up remove only rules with iif at our priorities, never a rule by
        priority alone (Mullvad's land next to ours: kernel default priority)."""
        self.assertNotRegex(self.route, r'rule del pref \S+ *(2>|\|\||;|$)')
        for m in re.findall(r'rule del pref \S+ (.*)', self.route):
            self.assertTrue(m.startswith('iif "$br"'), m)
        self.assertIn('TABLE=1836018789', self.route)
        self.assertEqual(int('0x6d6f6c65', 16), 1836018789)

    def test_before_mullvad_rules(self):
        for pref in re.findall(r'pref (\d+)', self.route):
            self.assertLess(int(pref), 32764)

    def test_ipv6_unreachable(self):
        self.assertNotIn('$IP -6 rule add pref 32701', self.route)
        self.assertIn('$IP -6 rule add pref 32702 iif "$br" unreachable', self.route)

    def test_unit_runs_it(self):
        self.assertIn('ExecStart=$route up ${MULLVAD_VM_BRIDGES[*]}', self.unit)
        self.assertIn('ExecReload=$route up ${MULLVAD_VM_BRIDGES[*]}', self.unit)
        self.assertIn('ExecStop=-$route down', self.unit)

    def test_usr_local_mounted_first(self):
        """/usr/local is a link into /var on Silverblue: a unit this early that runs a
        program there must wait for /var (203/EXEC at boot, 2026-12-21)."""
        root = os.path.dirname(SCRIPT)
        units = [self.unit.replace('$route', '/usr/local/sbin/kvmlan-route')]
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x != '.git']
            for n in files:
                if n.endswith('.service'):
                    with open(os.path.join(d, n), encoding='utf-8') as f:
                        units.append(f.read())
        seen = 0
        for u in units:
            if 'DefaultDependencies=no' in u and re.search(r'^Exec\w+=\S*/usr/local/', u, re.M):
                seen += 1
                self.assertRegex(u, r'(?m)^RequiresMountsFor=.*/var/usrlocal/sbin')
        self.assertGreaterEqual(seen, 3)


if __name__ == '__main__':
    unittest.main()

#
# tests for harden-workstation.sh sec_browsevm: the libvirt network "browse" it writes.
# The network XML (here document) is cut out of the section, its variables filled in
# (a made-up DNS upstream) and parsed; the "up to date" test must look for every
# setting the XML has, or an older network without one of them would be left as it is.
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import re
import unittest
import xml.etree.ElementTree as ET

SH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                  'harden-workstation.sh')


def section():
    with open(SH, encoding='utf-8') as f:
        text = f.read()
    m = re.search(r'^sec_browsevm\(\) \{\n(.*?)^\}\n', text, re.S | re.M)
    if not m:
        raise AssertionError('sec_browsevm not found')
    return m.group(1)


def network_xml():
    m = re.search(r'write_file "\$xml" 0644 <<EOF\n(.*?)^EOF\n', section(), re.S | re.M)
    if not m:
        raise AssertionError('network here document not found')
    body = m.group(1)
    for k, v in {'$net': 'browse', '$BROWSEVM_BRIDGE': 'virbr-browse', '$zone': 'browsevm',
                 '$dns': '192.168.122.1', '$BROWSEVM_NET': '192.168.123'}.items():
        body = body.replace(k, v)
    if '$' in body:
        raise AssertionError('variable left: ' + body)
    return ET.fromstring(body)


class BrowseNetwork(unittest.TestCase):
    def test_guest_ports_isolated(self):
        ports = network_xml().findall('port')
        self.assertEqual([p.get('isolated') for p in ports], ['yes'])

    def test_bridge_stp_off(self):
        b = network_xml().find('bridge')
        self.assertEqual((b.get('name'), b.get('stp')), ('virbr-browse', 'off'))

    def test_nat_and_one_dns_upstream(self):
        x = network_xml()
        self.assertEqual(x.find('forward').get('mode'), 'nat')
        self.assertEqual([f.get('addr') for f in x.findall('dns/forwarder')], ['192.168.122.1'])

    def test_up_to_date_check_covers_every_setting(self):
        m = re.search(r'if \[\[ (\$cur == .*?) \]\]; then\n'
                      r'\s*log "libvirt network \$net up to date', section(), re.S)
        self.assertIsNotNone(m)
        cond = m.group(1)
        for want in ("<forwarder addr='$dns'/>", "stp='off'", "value='stop-dns-rebind'",
                     "<port isolated='yes'/>"):
            self.assertIn(want, cond)


if __name__ == '__main__':
    unittest.main()

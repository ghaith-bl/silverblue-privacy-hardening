#
# tests for the browsevm viewer's sound socket: browsevm/browsevm-pulse.conf (a
# pipewire-pulse drop-in: an own socket whose clients are restricted, no recording, no
# module loading) and the launcher's use of it (never the normal socket)
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SH = os.path.join(ROOT, 'browsevm', 'browsevm.sh')
VIEW = os.path.join(ROOT, 'browsevm', 'browsevm-view.sh')
PULSE = os.path.join(ROOT, 'browsevm', 'browsevm-pulse.conf')


class ViewerSound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(PULSE, encoding='ascii') as f:
            cls.conf = re.sub(r'#.*', '', f.read())
        with open(VIEW, encoding='ascii') as f:
            cls.view = f.read()

    def test_own_restricted_socket_next_to_the_normal_one(self):
        addr = re.search(r'server\.address = \[(.*?)\n    \]', self.conf, re.S).group(1)
        self.assertIn('"unix:native"', addr)
        self.assertRegex(addr, r'\{ *address = "unix:browsevm" +client\.access = "restricted"')

    def test_no_module_loading(self):
        self.assertRegex(self.conf, r'pulse\.allow-module-loading = false')

    def test_restricted_clients_cannot_record(self):
        rule = re.search(r'pulse\.rules = \[(.*)\]', self.conf, re.S).group(1)
        # matched on a property the server sets, never one a client may set (pipewire.*)
        self.assertIn('matches = [ { pipewire.client.access = "restricted" } ]', rule)
        q = re.search(r'quirks = \[([^\]]*)\]', rule).group(1).split()
        self.assertIn('block-record-stream', q)

    def test_viewer_uses_only_the_restricted_socket(self):
        self.assertIn('PULSE=$RT/pulse/browsevm', self.view)
        self.assertNotIn('pulse/native"', self.view)
        self.assertNotRegex(self.view, r'(?m)^[^#]*pulse/native')

    def test_installed_by_browsevm_sh(self):
        with open(SH, encoding='ascii') as f:
            sh = f.read()
        self.assertIn('put 0644 "$HERE/browsevm-pulse.conf" "$PULSE_DIR/99-browsevm.conf"', sh)
        self.assertIn('PULSE_DIR=/etc/pipewire/pipewire-pulse.conf.d', sh)


if __name__ == '__main__':
    unittest.main()

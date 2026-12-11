#
# tests for the kargs section of harden-workstation.sh (stdlib + bash, no root, nothing
# outside a temp dir): IOMMU args by CPU vendor + iommu.passthrough=0, early PCI DMA off
# on EFI boots only, 32-bit off (IA32_EMULATION), wrong settings stop. tools/ia32.sh (the
# Steam switch) sourced the same way, rpm-ostree a shell function.
#
#   python3 -I -m unittest discover -s tests -t .
#
# The script is sourced; add_karg is a shell function that only prints its args, the CPU
# info and the EFI folder are files in the temp dir.
#
import os
import re
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      'harden-workstation.sh')
ANSI = re.compile(r'\x1b\[[0-9;]*m')
BASE = ('initcall_blacklist=af_alg_init page_alloc.shuffle=1 rd.shell=0 rd.emergency=halt '
        'init_on_free=1 iommu.strict=1 hash_pointers=always proc_mem.force_override=never '
        'module.sig_enforce=1 debugfs=off bdev_allow_write_mounted=0')
# /proc/cpuinfo head (host 2026-11-24: Alder Lake-P; AMD line from a Ryzen)
INTEL = 'processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\n'
AMD = 'processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\n'


class Kargs(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.d = self.dir.name
        self.efi = os.path.join(self.d, 'efi')
        os.makedirs(self.efi)

    def tearDown(self):
        self.dir.cleanup()

    def bash(self, cpuinfo, body='sec_kargs'):
        p = os.path.join(self.d, 'cpuinfo')
        with open(p, 'w') as f:
            f.write(cpuinfo)
        code = (f'source "$1"; BACKUP_ROOT="{self.d}/backup"; APPLIED_LIST="{self.d}/applied"; '
                f'CPUINFO="{p}"; EFI_DIR="{self.efi}"\n'
                'add_karg() { echo "KARG $*"; }\n' + body)
        r = subprocess.run(['bash', '-c', code, 'test', SCRIPT], capture_output=True,
                           text=True, timeout=60,
                           env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': self.d})
        return r.returncode, ANSI.sub('', r.stdout + r.stderr)

    def karg_line(self, out):
        lines = [ln for ln in out.splitlines() if ln.startswith('KARG ')]
        self.assertEqual(len(lines), 1, out)
        return lines[0][5:].split()

    def test_intel(self):
        rc, out = self.bash(INTEL)
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.karg_line(out), BASE.split() + [
            'intel_iommu=on', 'iommu.passthrough=0', 'efi=disable_early_pci_dma',
            'ia32_emulation=off'])

    def test_amd(self):
        rc, out = self.bash(AMD)
        self.assertEqual(rc, 0, out)
        args = self.karg_line(out)
        self.assertIn('amd_iommu=force_isolation', args)
        self.assertNotIn('intel_iommu=on', args)
        self.assertIn('iommu.passthrough=0', args)

    def test_unknown_vendor_warns_keeps_passthrough(self):
        rc, out = self.bash('processor\t: 0\nvendor_id\t: HygonGenuine\n')
        self.assertEqual(rc, 0, out)
        self.assertIn("CPU vendor 'HygonGenuine': no IOMMU arg", out)
        args = self.karg_line(out)
        self.assertNotIn('intel_iommu=on', args)
        self.assertIn('iommu.passthrough=0', args)

    def test_not_efi_no_early_pci_arg(self):
        os.rmdir(self.efi)
        rc, out = self.bash(INTEL)
        self.assertEqual(rc, 0, out)
        self.assertNotIn('efi=disable_early_pci_dma', self.karg_line(out))
        self.assertIn('not an EFI boot', out)

    def test_both_off(self):
        rc, out = self.bash(INTEL, 'IOMMU=no; EARLY_PCI_DMA_OFF=no; IA32_EMULATION=on; sec_kargs')
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.karg_line(out), BASE.split())

    def test_32bit_on_adds_none(self):
        rc, out = self.bash(INTEL, 'IA32_EMULATION=on; sec_kargs')
        self.assertEqual(rc, 0, out)
        self.assertFalse([a for a in self.karg_line(out) if a.startswith('ia32_emulation')])

    def test_nothing_wanted(self):
        rc, out = self.bash(INTEL, 'KERNEL_ARGS=(); IOMMU=no; EARLY_PCI_DMA_OFF=no; '
                            'IA32_EMULATION=on; sec_kargs')
        self.assertEqual(rc, 0, out)
        self.assertNotIn('KARG', out)
        self.assertIn('nothing to add', out)

    def test_wrong_values_stop(self):
        rc, out = self.bash(INTEL, 'IOMMU=on; sec_kargs')
        self.assertNotEqual(rc, 0)
        self.assertIn('IOMMU must be vendor or no', out)
        rc, out = self.bash(INTEL, 'EARLY_PCI_DMA_OFF=maybe; sec_kargs')
        self.assertNotEqual(rc, 0)
        self.assertIn('EARLY_PCI_DMA_OFF must be yes or no', out)
        rc, out = self.bash(INTEL, 'IA32_EMULATION=no; sec_kargs')
        self.assertNotEqual(rc, 0)
        self.assertIn('IA32_EMULATION must be off or on', out)


TOOL = os.path.join(os.path.dirname(SCRIPT), 'tools', 'ia32.sh')


class Ia32Tool(unittest.TestCase):
    """tools/ia32.sh: kernel args read as the kernel does, on / off change only the
    ia32_emulation words, nothing when already so."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.d = self.dir.name
        self.log = os.path.join(self.d, 'rpm-ostree.log')

    def tearDown(self):
        self.dir.cleanup()

    def run_tool(self, args, booted, kargs, uid=0):
        cmdline = os.path.join(self.d, 'cmdline')
        with open(cmdline, 'w') as f:
            f.write(booted + '\n')
        code = (f'source "$1"; CMDLINE="{cmdline}"\n'
                f'id() {{ echo {uid}; }}\n'
                f'rpm-ostree() {{ if [[ $# -eq 1 ]]; then echo "{kargs}"; '
                f'else echo "$*" >> "{self.log}"; fi; }}\n'
                'ia32_probe() { echo probe; }\n'
                'main "${@:2}"')
        r = subprocess.run(['bash', '-c', code, 'test', TOOL] + args, capture_output=True,
                           text=True, timeout=60, env={'PATH': '/usr/bin:/bin', 'HOME': self.d})
        calls = []
        if os.path.exists(self.log):
            with open(self.log) as f:
                calls = f.read().split('\n')[:-1]
        return r.returncode, r.stdout + r.stderr, calls

    def state(self, args):
        r = subprocess.run(['bash', '-c', 'source "$1"; ia32_state "$2"', 'test', TOOL, args],
                           capture_output=True, text=True, timeout=30)
        return r.stdout.strip()

    def test_state_as_the_kernel_reads_it(self):
        for args, want in (('quiet', 'on'), ('ia32_emulation=off', 'off'),
                           ('ia32_emulation=0', 'off'), ('ia32_emulation=N', 'off'),
                           ('ia32_emulation=false', 'off'), ('ia32_emulation=on', 'on'),
                           ('ia32_emulation=1 x', 'on'),
                           ('ia32_emulation=off ia32_emulation=1', 'on'),
                           ('ia32_emulation=1 ia32_emulation=off', 'off')):
            self.assertEqual(self.state(args), want, args)

    def test_on_deletes_the_words(self):
        rc, out, calls = self.run_tool(['on'], 'quiet ia32_emulation=off',
                                       'quiet ia32_emulation=off ia32_emulation=0')
        self.assertEqual(rc, 0, out)
        self.assertEqual(calls, ['kargs --delete=ia32_emulation=off --delete=ia32_emulation=0'])
        self.assertIn('next boot: on', out)
        self.assertIn('systemctl reboot', out)

    def test_off_appends(self):
        rc, out, calls = self.run_tool(['off'], 'quiet', 'quiet ia32_emulation=1')
        self.assertEqual(rc, 0, out)
        self.assertEqual(calls, ['kargs --delete=ia32_emulation=1 --append=ia32_emulation=off'])
        self.assertIn('this boot: kernel arg says on, a 32-bit test program: probe', out)

    def test_nothing_when_already_so(self):
        rc, out, calls = self.run_tool(['off'], 'ia32_emulation=off', 'ia32_emulation=off')
        self.assertEqual((rc, calls), (0, []), out)
        self.assertIn('already off', out)
        self.assertNotIn('reboot', out)
        rc, out, calls = self.run_tool(['status'], 'quiet', 'quiet')
        self.assertEqual((rc, calls), (0, []), out)
        self.assertIn('next boot: on', out)

    def test_refusals(self):
        rc, out, calls = self.run_tool(['on'], 'quiet', 'quiet', uid=1000)
        self.assertEqual((rc, calls), (1, []))
        self.assertIn('run with sudo', out)
        rc, out, _ = self.run_tool(['maybe'], 'quiet', 'quiet')
        self.assertEqual(rc, 2)
        rc, out, _ = self.run_tool(['on', 'off'], 'quiet', 'quiet')
        self.assertEqual(rc, 1)

    def test_probe(self):
        """the 96-byte program runs where 32-bit is on (CI, most kernels): exit 42 -> on;
        where it is off the probe says off"""
        r = subprocess.run(['bash', '-c', 'source "$1"; ia32_probe', 'test', TOOL],
                           capture_output=True, text=True, timeout=60)
        self.assertIn(r.stdout.strip(), ('on', 'off'), r.stderr)


if __name__ == '__main__':
    unittest.main()

#
# tests for browsevm/browsevm.sh cpus_without_sibling: which host CPUs the browsing VM is
# pinned to (cores without an SMT sibling). The function is cut out of the script and
# run on a fake /sys/devices/system/cpu.
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import subprocess
import tempfile
import unittest

SH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                  'browsevm', 'browsevm.sh')
CUT = r'/^cpus_without_sibling()/,/^}/p'


def cpus(topology, offline=()):
    """topology: {cpu number: thread_siblings_list text}"""
    with tempfile.TemporaryDirectory() as d:
        for c, sib in topology.items():
            t = os.path.join(d, f'cpu{c}', 'topology')
            os.makedirs(t)
            with open(os.path.join(t, 'thread_siblings_list'), 'w', encoding='ascii') as f:
                f.write(sib + '\n')
            if c:
                with open(os.path.join(d, f'cpu{c}', 'online'), 'w', encoding='ascii') as f:
                    f.write('0\n' if c in offline else '1\n')
        os.makedirs(os.path.join(d, 'cpufreq'))
        code = f'source <(sed -n "{CUT}" "$1"); SYSCPU="$2"; cpus_without_sibling'
        r = subprocess.run(['bash', '-c', code, 'test', SH, d], capture_output=True,
                           text=True, timeout=30, env={'PATH': '/usr/bin:/bin'})
    if r.returncode != 0:
        raise AssertionError(r.stderr)
    return r.stdout.strip()


class CpusWithoutSibling(unittest.TestCase):
    def test_hybrid(self):
        # 6 cores with 2 threads (0-11), 8 cores with 1 (12-19), as a 12th gen laptop
        t = {c: f'{c - c % 2}-{c - c % 2 + 1}' for c in range(12)}
        t.update({c: str(c) for c in range(12, 20)})
        self.assertEqual(cpus(t), '12,13,14,15,16,17,18,19')

    def test_comma_form_counts_as_sibling(self):
        self.assertEqual(cpus({0: '0,4', 4: '0,4', 1: '1', 2: '2'}), '1,2')

    def test_every_core_smt_gives_nothing(self):
        self.assertEqual(cpus({0: '0-1', 1: '0-1', 2: '2-3', 3: '2-3'}), '')

    def test_one_single_cpu_is_not_enough(self):
        self.assertEqual(cpus({0: '0-1', 1: '0-1', 2: '2'}), '')

    def test_offline_cpu_left_out(self):
        self.assertEqual(cpus({0: '0', 1: '1', 2: '2'}, offline=(2,)), '0,1')

    def test_numeric_order(self):
        self.assertEqual(cpus({c: str(c) for c in (2, 10, 1)}), '1,2,10')


if __name__ == '__main__':
    unittest.main()

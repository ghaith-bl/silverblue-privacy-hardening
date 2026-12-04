#
# tests for harden-workstation.sh no_links_in_repo: root copies files from the repo, so a
# symbolic link in the tree (outside .git) stops the run before any section.
#
#   python3 -I -B -m unittest discover -s tests
#
# The script is copied into a temp dir (its own folder = the "repo") and sourced there.
#
import os
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      'harden-workstation.sh')


class RepoLinks(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.d = self.dir.name
        self.copy = os.path.join(self.d, 'harden-workstation.sh')
        shutil.copy(SCRIPT, self.copy)
        os.makedirs(os.path.join(self.d, 'docs'))

    def tearDown(self):
        self.dir.cleanup()

    def check(self):
        r = subprocess.run(['bash', '-c', 'source "$1"; no_links_in_repo; echo passed',
                            'test', self.copy], capture_output=True, text=True, timeout=60,
                           env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': self.d})
        return r.returncode, r.stdout + r.stderr

    def test_tree_without_links_passes(self):
        rc, out = self.check()
        self.assertEqual(rc, 0, out)
        self.assertIn('passed', out)

    def test_link_refused(self):
        os.symlink('/etc/passwd', os.path.join(self.d, 'docs', 'rules.md'))
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn('symbolic link in the repo: docs/rules.md', out)
        self.assertNotIn('passed', out)

    def test_dangling_link_refused(self):
        os.symlink('nowhere', os.path.join(self.d, 'x'))
        rc, out = self.check()
        self.assertEqual(rc, 1)
        self.assertIn('symbolic link in the repo: x', out)

    def test_links_in_git_dir_ignored(self):
        hooks = os.path.join(self.d, '.git', 'hooks')
        os.makedirs(hooks)
        os.symlink('../../tools/check-private-info.sh', os.path.join(hooks, 'pre-commit'))
        rc, out = self.check()
        self.assertEqual(rc, 0, out)


if __name__ == '__main__':
    unittest.main()

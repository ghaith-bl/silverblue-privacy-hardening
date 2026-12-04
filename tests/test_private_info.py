#
# tests for tools/check-private-info.sh (stdlib + git, no network): generic patterns, the
# local word list, binary files (metadata only, Exif), images to look at, the allow file,
# binary blobs in the history. Generic mode only: no value of this machine is read.
#
#   python3 -I -B -m unittest discover -s tests
#
# Each test makes a small git repo in a temp dir; the word list lives in the temp HOME.
#
import hashlib
import os
import re
import struct
import subprocess
import tempfile
import unittest
import zlib

CHECK = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     'tools', 'check-private-info.sh')
ANSI = re.compile(r'\x1b\[[0-9;]*m')
WORD = 'Zebrafruit'                 # made up, stands for a router brand or a place
# built at run time, so this file itself is no finding of the check
MAIL = 'someone' + '@' + 'mail.test'
AWS = 'AKIA' + 'ABCDEFGHIJKLMNOP'


def png(text_chunks=()):
    def chunk(kind, body):
        return (struct.pack('>I', len(body)) + kind + body
                + struct.pack('>I', zlib.crc32(kind + body) & 0xffffffff))
    out = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 1, 1, 8, 0, 0, 0, 0))
    for kind, body in text_chunks:
        out += chunk(kind, body)
    return out + chunk(b'IDAT', zlib.compress(b'\0\0')) + chunk(b'IEND', b'')


def jpeg(app=b'', pixels=b''):
    out = b'\xff\xd8' + b'\xff\xe0' + struct.pack('>H', 16) + b'JFIF\0\x01\x01\0\0\x01\0\x01\0\0'
    if app:
        out += b'\xff\xe1' + struct.pack('>H', len(app) + 2) + app
    return out + b'\xff\xda' + struct.pack('>H', 8) + b'\x01\x01\0\0?\0' + pixels + b'\xff\xd9'


class PrivateInfo(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.dir.name, 'home')
        self.repo = os.path.join(self.dir.name, 'repo')
        os.makedirs(self.home)
        os.makedirs(self.repo)
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': self.home, 'PRIVATE_INFO_GENERIC': '1',
                    'GIT_CONFIG_NOSYSTEM': '1', 'LC_ALL': 'C.UTF-8'}
        self.git('init', '-q', '-b', 'main')
        self.put('README.md', b'notes\n')
        self.commit()

    def tearDown(self):
        self.dir.cleanup()

    def git(self, *args):
        subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', *args],
                       cwd=self.repo, env=self.env, check=True, capture_output=True)

    def put(self, path, data):
        full = os.path.join(self.repo, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, 'wb') as f:
            f.write(data)
        return hashlib.sha256(data).hexdigest()

    def commit(self):
        self.git('add', '-A')
        self.git('commit', '-q', '-m', 'files')

    def words(self, *lines, path=None):
        path = path or os.path.join(self.home, '.config', 'check-private-info', 'words')
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines) + '\n')
        return path

    def check(self, *args, env=None):
        r = subprocess.run([CHECK, *args], cwd=self.repo, env={**self.env, **(env or {})},
                           capture_output=True, text=True, timeout=120)
        return r.returncode, ANSI.sub('', r.stdout + r.stderr)

    def test_clean(self):
        rc, out = self.check('--tree')
        self.assertEqual(rc, 0, out)
        self.assertIn('clean', out)

    def test_generic_pattern(self):
        self.put('conf.txt', f'key {AWS}\n'.encode())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 1, out)
        self.assertIn('aws-key', out)

    def test_word_found_and_masked(self):
        self.words('# made-up words', WORD)
        self.put('docs/net.md', f'the {WORD.lower()} router at home\n'.encode())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 1, out)
        self.assertIn('word', out)
        self.assertIn('(word list line 2)', out)       # which line of the list, not the word
        self.assertNotIn(WORD.lower(), out.lower())

    def test_word_whole_word_only(self):
        self.words(WORD)
        self.put('docs/net.md', f'{WORD}s and x{WORD}\n'.encode())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 0, out)

    def test_word_list_inside_repo_refused(self):
        path = self.words(WORD, path=os.path.join(self.repo, 'notes', 'words'))
        rc, out = self.check('--tree', env={'PRIVATE_INFO_WORDS': path})
        self.assertEqual(rc, 2, out)
        self.assertIn('inside the scanned repo', out)

    def test_image_needs_a_rule(self):
        sha = self.put('docs/img/a.png', png())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 1, out)
        self.assertIn('image', out)
        self.assertIn(sha, out)                    # in full: it goes into the allow file
        self.put('.private-info-allow', f'image  docs/img/a.png  {sha}\n'.encode())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 0, out)

    def test_changed_image_needs_a_new_rule(self):
        old = self.put('docs/img/a.png', png())
        self.put('.private-info-allow', f'image  docs/img/a.png  {old}\n'.encode())
        self.put('docs/img/a.png', png([(b'tEXt', b'Comment\0new picture')]))
        rc, out = self.check('--tree')
        self.assertEqual(rc, 1, out)
        self.assertIn('unused rule', out)

    def test_png_text_chunk_checked(self):
        sha = self.put('docs/img/a.png', png([(b'tEXt', b'Author\0' + MAIL.encode())]))
        self.put('.private-info-allow', f'image  docs/img/a.png  {sha}\n'.encode())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 1, out)
        self.assertIn('email', out)

    def test_png_ztxt_unpacked(self):
        self.words(WORD)
        body = b'Comment\0\0' + zlib.compress(f'taken at {WORD}'.encode())
        sha = self.put('docs/img/a.png', png([(b'zTXt', body)]))
        self.put('.private-info-allow', f'image  docs/img/a.png  {sha}\n'.encode())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 1, out)
        self.assertIn('word', out)

    def test_jpeg_exif_found(self):
        sha = self.put('docs/img/a.jpg', jpeg(app=b'Exif\0\0II*\0\x08\0\0\0\0\0'))
        self.put('.private-info-allow', f'image  docs/img/a.jpg  {sha}\n'.encode())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 1, out)
        self.assertIn('exif', out)

    def test_jpeg_pixels_not_read_as_text(self):
        sha = self.put('docs/img/a.jpg', jpeg(pixels=b'\x01' + MAIL.encode() + b'\x02 ' + AWS.encode()))
        self.put('.private-info-allow', f'image  docs/img/a.jpg  {sha}\n'.encode())
        rc, out = self.check('--tree')
        self.assertEqual(rc, 0, out)

    def test_other_binary_text_checked(self):
        self.put('tools/blob.bin', b'\0\x01\x02 user ' + MAIL.encode() + b' \0')
        rc, out = self.check('--tree')
        self.assertEqual(rc, 1, out)
        self.assertIn('email', out)

    def test_binary_blob_in_history(self):
        self.words(WORD)
        self.put('old.bin', b'\0\x01' + f' made at {WORD} \0'.encode())
        self.commit()
        os.remove(os.path.join(self.repo, 'old.bin'))
        self.commit()
        rc, out = self.check('--tree')
        self.assertEqual(rc, 0, out)
        rc, out = self.check()
        self.assertEqual(rc, 1, out)
        self.assertIn('old.bin', out)
        self.assertIn('word', out)


if __name__ == '__main__':
    unittest.main()

#
# tests for integrity/logseal (forward-secure log seals): the export parser, the key chain,
# a found change in a sealed journal entry / audit byte / seal, a removed seal up to a
# checkpoint, a power cut between the steps of a seal, audit rotation, gone journal files
# (journald's rule: first entry + MaxRetentionSec, by the seal that saw it gone), audit ids
# without the device number (old ids still match);
# the unit, timer and section agree with the tool; logseal-check (the weekly drive check)
# mounts for root only, verifies before it unmounts, sees the text console through sudo's
# pty, is installed by the section. Temp dirs, a fake journalctl / systemd-analyze / ps
# only (stdlib, no root).
#
#   python3 -I -B -m unittest discover -s tests
#
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(HERE, 'integrity', 'logseal')
UNIT = os.path.join(HERE, 'integrity', 'logseal.service')
TIMER = os.path.join(HERE, 'integrity', 'logseal.timer')
CHECK = os.path.join(HERE, 'integrity', 'logseal-check.sh')
SCRIPT = os.path.join(HERE, 'harden-workstation.sh')
README = os.path.join(HERE, 'README.md')

FAKE_JOURNALCTL = r'''#!{python} -I
# fake journalctl: --file F -o export [--after-cursor C]; the entries come from F.json
import json, sys
a = sys.argv[1:]
path = a[a.index("--file") + 1]
after = a[a.index("--after-cursor") + 1] if "--after-cursor" in a else None
with open(path + ".json") as f:
    entries = json.load(f)
start = 0
if after is not None:
    curs = [e["__CURSOR"] for e in entries]
    if after not in curs:
        sys.stderr.write("Failed to seek to cursor\n")
        sys.exit(1)
    start = curs.index(after) + 1
out = sys.stdout.buffer
for e in entries[start:]:
    for k, v in e.items():
        b = v.encode()
        if "\n" in v:
            out.write(k.encode() + b"\n" + len(b).to_bytes(8, "little") + b + b"\n")
        else:
            out.write(k.encode() + b"=" + b + b"\n")
    out.write(b"\n")
'''


FAKE_ANALYZE = r'''#!/bin/sh
# fake systemd-analyze: cat-config prints $FAKE_CONF; timespan knows 1month and 2week
case $1 in
  cat-config) cat "$FAKE_CONF" ;;
  timespan) case $2 in
              1month) printf 'Original: 1month\n      us: 2629800000000\n   Human: 1month\n' ;;
              2week) printf 'Original: 2week\n      us: 1209600000000\n   Human: 2w\n' ;;
              *) echo "Failed to parse time span" >&2; exit 1 ;;
            esac ;;
esac
'''

MONTH = 2629800             # systemd's 1month in s
SID = 'fe' * 16             # the seqnum id in archived journal file names


def archived(head_s, seq=1):
    """an archived journal file name as journald gives it: seqnum id, head seqnum, head time"""
    return f'system@{SID}-{seq:016x}-{int(head_s * 1e6):016x}.journal'


class Clock:
    """the time module, shifted by d seconds"""
    def __init__(self, d):
        self.d = d

    def __getattr__(self, name):
        return getattr(time, name)

    def time(self):
        return time.time() + self.d


def load_tool():
    loader = importlib.machinery.SourceFileLoader('logseal', TOOL)
    spec = importlib.util.spec_from_loader('logseal', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def read(path):
    with open(path) as f:
        return f.read()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.L = L = load_tool()
        L.STATE_DIR = os.path.join(t, 'state')
        L.JOURNAL_DIR = os.path.join(t, 'journal')
        L.AUDIT_DIR = os.path.join(t, 'audit')
        L.JOURNALCTL = os.path.join(t, 'journalctl')
        L.CHATTR = shutil.which('true') or '/bin/true'
        L._other_device = lambda a, b: True
        L.say = lambda msg: None
        self.jdir = os.path.join(L.JOURNAL_DIR, '0123456789abcdef0123456789abcdef')
        self.drive = os.path.join(t, 'drive')
        for d in (self.jdir, L.AUDIT_DIR, self.drive):
            os.makedirs(d)
        with open(L.JOURNALCTL, 'w') as f:
            f.write(FAKE_JOURNALCTL.replace('{python}', sys.executable))
        os.chmod(L.JOURNALCTL, 0o755)
        self.seq = 0
        self.add_file('system.journal', 'aa' * 16)
        self.add_entries('system.journal', 3)
        self.audit('audit.log', 3)

    def tearDown(self):
        self.tmp.cleanup()

    # a journal file: the header the tool reads (signature, file id) + its entries as JSON
    def add_file(self, name, fid_hex):
        p = os.path.join(self.jdir, name)
        with open(p, 'wb') as f:
            f.write(b'LPKSHHRH' + bytes(16) + bytes.fromhex(fid_hex) + bytes(64))
        with open(p + '.json', 'w') as f:
            json.dump([], f)
        return p

    def entries(self, name):
        with open(os.path.join(self.jdir, name) + '.json') as f:
            return json.load(f)

    def set_entries(self, name, entries):
        with open(os.path.join(self.jdir, name) + '.json', 'w') as f:
            json.dump(entries, f)

    def add_entries(self, name, n, t_us=None):
        es = self.entries(name)
        for _ in range(n):
            self.seq += 1
            es.append({'__CURSOR': f's=x;i={self.seq:x}', '__REALTIME_TIMESTAMP':
                       str(t_us if t_us is not None else int(time.time() * 1e6) + self.seq),
                       '__SEQNUM': str(self.seq), '_PID': str(100 + self.seq),
                       'MESSAGE': f'line {self.seq}', 'BIN': f'two\nlines {self.seq}'})
        self.set_entries(name, es)

    def audit(self, name, n):
        with open(os.path.join(self.L.AUDIT_DIR, name), 'ab') as f:
            for _ in range(n):
                self.seq += 1
                f.write(f'type=SYSCALL msg=audit({1797000000 + self.seq}.000:{self.seq}): x=1\n'.encode())

    def init(self):
        os.makedirs(self.L.STATE_DIR, mode=0o700, exist_ok=True)
        return self.L.cmd_init(self.drive)

    def k0(self, chain):
        return self.L.key_read(os.path.join(self.drive, 'logseal', chain, 'k0'))

    def problems(self, quick=False):
        return self.L.verify(self.drive, quick=quick)[0]


class TestFormat(Base):
    def test_export_parser_text_and_binary(self):
        import io
        data = (b'A=1\nMESSAGE=hi=there\nBIN\n' + (5).to_bytes(8, 'little') + b'x\ny z\n\n'
                b'A=2\n')
        got = list(self.L.export_entries(io.BytesIO(data)))
        self.assertEqual(got, [[(b'A', b'1'), (b'MESSAGE', b'hi=there'), (b'BIN', b'x\ny z')],
                               [(b'A', b'2')]])

    def test_digest_ignores_cursor_seqnum_and_order(self):
        import hashlib
        a, b = hashlib.sha256(), hashlib.sha256()
        self.L.entry_digest(a, [(b'__CURSOR', b's=1'), (b'MESSAGE', b'm'), (b'_PID', b'1')])
        self.L.entry_digest(b, [(b'_PID', b'1'), (b'__SEQNUM', b'9'), (b'MESSAGE', b'm'),
                                (b'__CURSOR', b's=2')])
        self.assertEqual(a.hexdigest(), b.hexdigest())

    def test_key_chain_moves_and_k0_leaves_the_machine(self):
        chain = self.init()
        _, k0 = self.k0(chain)
        i, k = self.L.key_read(os.path.join(self.L.STATE_DIR, 'key'))
        self.assertEqual(i, 1)
        self.assertEqual(k, self.L.evolve(k0))
        self.assertNotIn(k0.hex(), read(os.path.join(self.L.STATE_DIR, 'key')))
        self.assertEqual(os.stat(os.path.join(self.L.STATE_DIR, 'key')).st_mode & 0o777, 0o600)


class TestVerify(Base):
    def test_clean_chain_checks_out(self):
        self.init()
        self.add_entries('system.journal', 2)
        self.audit('audit.log', 2)
        rec = self.L.seal()
        self.assertEqual((rec['i'], len(rec['journal']), len(rec['audit'])), (1, 1, 1))
        self.assertEqual(rec['journal'][0]['n'], 2)
        self.L.seal()                                    # nothing new: an empty seal
        self.assertEqual(self.problems(), [])

    def test_changed_audit_byte_found(self):
        self.init()
        p = os.path.join(self.L.AUDIT_DIR, 'audit.log')
        with open(p, 'r+b') as f:
            f.seek(-5, os.SEEK_END)
            f.write(b'2')
        self.assertTrue(any('audit log audit.log' in x and 'changed' in x for x in self.problems()))

    def test_changed_journal_entry_found(self):
        self.init()
        es = self.entries('system.journal')
        es[1]['MESSAGE'] = 'something else'
        self.set_entries('system.journal', es)
        self.assertTrue(any('entries changed' in x for x in self.problems()))

    def test_removed_journal_entry_found(self):
        self.init()
        es = self.entries('system.journal')
        del es[1]
        self.set_entries('system.journal', es)
        self.assertTrue(any('entries changed' in x for x in self.problems()))

    def test_seal_remade_with_the_current_key_is_found(self):
        self.init()
        self.audit('audit.log', 1)
        self.L.seal()
        seals = os.path.join(self.L.STATE_DIR, 'seals.jsonl')
        lines = read(seals).splitlines()
        rec = json.loads(lines[1])
        rec['audit'] = []                                 # hide the new audit line
        _, k_now = self.L.key_read(os.path.join(self.L.STATE_DIR, 'key'))
        rec['tag'] = self.L.tag_of(k_now, rec)            # root has only the current key
        lines[1] = json.dumps(rec)
        with open(seals, 'w') as f:
            f.write('\n'.join(lines) + '\n')
        probs = self.problems(quick=True)
        self.assertTrue(any(x.startswith('seal 1: tag wrong') for x in probs), probs)

    def test_removed_seals_found_up_to_the_checkpoint(self):
        self.init()                                       # checkpoint 0
        self.L.seal()
        self.L.checkpoint(self.drive)                     # checkpoint 1
        self.L.seal()
        seals = os.path.join(self.L.STATE_DIR, 'seals.jsonl')
        lines = read(seals).splitlines()
        with open(seals, 'w') as f:
            f.write(lines[0] + '\n')
        probs = self.problems(quick=True)
        self.assertTrue(any('checkpoint 1' in x and 'removed' in x for x in probs), probs)

    def test_power_cut_after_the_seal_before_the_state(self):
        self.init()
        st_path = os.path.join(self.L.STATE_DIR, 'state.json')
        key_path = os.path.join(self.L.STATE_DIR, 'key')
        st0, key0 = read(st_path), read(key_path)
        self.audit('audit.log', 1)
        self.L.seal()
        with open(st_path, 'w') as f:                     # state and key never written
            f.write(st0)
        with open(key_path, 'w') as f:
            f.write(key0)
        self.audit('audit.log', 1)
        rec = self.L.seal()
        self.assertEqual(rec['i'], 2)
        self.assertEqual(self.problems(), [])

    def test_power_cut_after_the_state_before_the_key(self):
        self.init()
        key_path = os.path.join(self.L.STATE_DIR, 'key')
        key0 = read(key_path)
        self.L.seal()
        with open(key_path, 'w') as f:                    # key not moved on
            f.write(key0)
        self.L.seal()
        self.assertEqual(self.problems(), [])

    def test_key_ahead_of_the_seals_refused(self):
        chain = self.init()
        _, k0 = self.k0(chain)
        key_path = os.path.join(self.L.STATE_DIR, 'key')
        with open(key_path, 'wb') as f:
            f.write(self.L.key_line(7, k0))
        with self.assertRaises(self.L.Error):
            self.L.seal()

    def test_audit_rotation_keeps_the_seals_valid(self):
        self.init()
        a = os.path.join(self.L.AUDIT_DIR, 'audit.log')
        os.rename(a, a + '.1')
        self.audit('audit.log', 2)
        rec = self.L.seal()
        self.assertEqual([p['file'] for p in rec['audit']], ['audit.log'])
        self.assertEqual(self.problems(), [])

    def gone(self, name, fid, head_s):
        """an archived journal file whose first entry is at head_s; its last entries are new
        (journald goes by the first one)"""
        self.add_file(name, fid)
        self.add_entries(name, 1, t_us=int(head_s * 1e6))
        self.add_entries(name, 2)

    def test_gone_journal_file_by_journalds_rule(self):
        self.L.journal_retention = lambda: MONTH
        old, young = archived(time.time() - 40 * 86400), archived(time.time() - 10 * 86400, 2)
        self.gone(old, 'bb' * 16, time.time() - 40 * 86400)
        self.gone(young, 'cc' * 16, time.time() - 10 * 86400)
        self.add_file('user-1001.journal', 'ee' * 16)
        self.add_entries('user-1001.journal', 2)
        self.init()
        for n in (old, young, 'user-1001.journal'):
            os.unlink(os.path.join(self.jdir, n))
        probs, infos = self.L.verify(self.drive)
        self.assertEqual(len(probs), 2, probs)
        self.assertTrue(any(young.replace(SID, '<id>') + ' gone 490.' in p
                            and 'h before journald may remove it' in p for p in probs), probs)
        self.assertTrue(any('user-1001.journal gone: an active file' in p for p in probs), probs)
        self.assertTrue(any('gone by age (retention / rotation): 1' in x for x in infos), infos)

    def test_gone_early_stays_a_problem_after_its_time(self):
        # removed 10 days after its first entry, seen gone by the next seal; a month later
        # journald would be allowed to: still a problem (the seal saw it gone before that)
        self.L.journal_retention = lambda: MONTH
        name = archived(time.time() - 10 * 86400)
        self.gone(name, 'bb' * 16, time.time() - 10 * 86400)
        self.init()
        os.unlink(os.path.join(self.jdir, name))
        rec = self.L.seal()
        self.assertTrue(any(n.startswith('journal file gone: ' + 'bb' * 16) for n in rec['notes']))
        self.L.time = Clock(40 * 86400)
        probs, _ = self.L.verify(self.drive)
        self.assertEqual(len(probs), 1, probs)
        self.assertIn('h before journald may remove it', probs[0])

    def test_gone_journal_file_without_retention_is_a_problem(self):
        self.L.journal_retention = lambda: 0
        name = archived(time.time() - 400 * 86400)
        self.gone(name, 'bb' * 16, time.time() - 400 * 86400)
        self.init()
        os.unlink(os.path.join(self.jdir, name))
        probs, _ = self.L.verify(self.drive)
        self.assertEqual(len(probs), 1, probs)
        self.assertIn('journald has no MaxRetentionSec', probs[0])

    def test_journal_head_from_the_name_as_journald(self):
        head = 1790000000.25                         # the time in the name, in us
        self.assertEqual(self.L.journal_head(archived(head, 0x1234)), head)
        corrupt = '@'.join(('system', f'{int(head * 1e6):016x}-{0xabc:016x}.journal~'))
        self.assertEqual(self.L.journal_head(corrupt), head)   # renamed by journald: time first
        self.assertIsNone(self.L.journal_head('system.journal'))
        self.assertIsNone(self.L.journal_head('user-1000.journal'))

    def test_retention_read_with_systemds_parser(self):
        t = self.tmp.name
        fake = os.path.join(t, 'systemd-analyze')
        with open(fake, 'w') as f:
            f.write(FAKE_ANALYZE)
        os.chmod(fake, 0o755)
        self.L.SYSTEMD_ANALYZE = fake
        conf = os.path.join(t, 'journald.conf')
        self.L.ENV = dict(self.L.ENV, FAKE_CONF=conf)
        for text, want in (('[Journal]\nMaxRetentionSec=1month\n', MONTH),
                           ('[Journal]\nMaxRetentionSec=1month\n# x\nMaxRetentionSec=2week\n', 1209600),
                           ('[Journal]\nMaxRetentionSec=1month\nMaxRetentionSec=\n', 0),
                           ('[Journal]\nStorage=persistent\n', 0),
                           ('[Journal]\nMaxRetentionSec=nonsense\n', 0)):
            with open(conf, 'w') as f:
                f.write(text)
            self.assertEqual(self.L.journal_retention(), want, text)
        self.L.SYSTEMD_ANALYZE = os.path.join(t, 'missing')
        self.assertEqual(self.L.journal_retention(), 0)

    def test_audit_ids_without_the_device_number_old_ids_still_match(self):
        new_style = self.L.audit_files
        self.L.audit_files = lambda: {f'57:{k}': v for k, v in new_style().items()}
        self.init()                                  # seals and state with the old ids
        self.L.audit_files = new_style               # the device number is no part any more
        self.audit('audit.log', 2)
        rec = self.L.seal()
        self.assertEqual(rec['notes'], [])
        self.assertEqual(len(rec['audit']), 1)
        self.assertRegex(rec['audit'][0]['id'], r'^\d+:[0-9a-f]{16}$')
        self.assertGreater(rec['audit'][0]['from'], 0)   # only the new lines, not again from 0
        self.assertEqual(self.problems(), [])
        with open(os.path.join(self.L.AUDIT_DIR, 'audit.log'), 'r+b') as f:
            f.seek(len(f.readline()) + 5)            # a byte in the second line
            f.write(b'X')
        self.assertTrue(any('audit log audit.log: bytes 0-' in p for p in self.problems()))

    def test_journal_file_renamed_on_rotation_still_checks(self):
        self.init()
        os.rename(os.path.join(self.jdir, 'system.journal'), os.path.join(self.jdir, 'system-old.journal'))
        os.rename(os.path.join(self.jdir, 'system.journal.json'), os.path.join(self.jdir, 'system-old.journal.json'))
        self.add_file('system.journal', 'dd' * 16)
        self.add_entries('system.journal', 1)
        self.L.seal()
        self.assertEqual(self.problems(), [])

    def test_init_twice_refused_new_keeps_the_old_seals(self):
        old = self.init()
        with self.assertRaises(self.L.Error):
            self.init()
        os.makedirs(self.L.STATE_DIR, exist_ok=True)
        new = self.L.cmd_init(self.drive, new=True)
        self.assertNotEqual(old, new)
        self.assertTrue(os.path.isfile(os.path.join(self.L.STATE_DIR, f'old-{old}', 'seals.jsonl')))
        self.assertEqual(self.problems(), [])

    def test_init_refuses_a_folder_on_this_disk(self):
        self.L._other_device = lambda a, b: False
        with self.assertRaises(self.L.Error):
            self.init()

    def test_status_after_a_seal(self):
        self.init()
        self.assertEqual(self.L.status(), 0)


class TestUnits(unittest.TestCase):
    def setUp(self):
        self.L = load_tool()

    def test_unit_runs_the_installed_tool_only_with_a_key(self):
        u = read(UNIT)
        self.assertIn('ExecStart=/usr/local/sbin/logseal seal\n', u)
        self.assertIn(f'ConditionPathExists={self.L.STATE_DIR}/key\n', u)
        self.assertIn('IPAddressDeny=any\n', u)
        self.assertNotRegex(u, r'(?m)^ProtectSystem=')

    def test_timer_matches_the_interval(self):
        t = read(TIMER)
        m = re.search(r'(?m)^OnUnitActiveSec=(\d+)min$', t)
        self.assertTrue(m)
        self.assertEqual(int(m.group(1)) * 60, self.L.INTERVAL)

    def test_section_installs_it_before_the_aide_baseline(self):
        s = read(SCRIPT)
        secs = re.search(r'(?m)^SECTIONS=\(([^)]*)\)', s).group(1).split()
        self.assertLess(secs.index('logseal'), secs.index('integrity'))
        self.assertIn('      logseal)     sec_logseal ;;', s)
        self.assertIn('write_file "$tool" 0755 < "$src/logseal"', s)
        self.assertIn('tool=/usr/local/sbin/logseal', s)
        self.assertIn('| `logseal`     |', read(README))


class TestCheckTool(unittest.TestCase):
    def setUp(self):
        self.c = read(CHECK)

    def test_section_installs_it_root_owned(self):
        s = read(SCRIPT)
        self.assertIn('write_file /usr/local/sbin/logseal-check 0755 < "$src/logseal-check.sh"', s)
        self.assertIn('for f in logseal logseal-check.sh logseal.service logseal.timer; do', s)
        self.assertIn('sudo logseal-check', read(README))

    def test_runs_the_installed_tools_only(self):
        self.assertIn('LOGSEAL=/usr/local/sbin/logseal\n', self.c)
        self.assertIn('ALLOW=/usr/local/sbin/usb-allow-storage\n', self.c)
        self.assertIn('[[ $EUID -eq 0 ]] || die', self.c)

    def test_mounts_for_root_only_and_always_unmounts(self):
        self.assertIn('opts=nosuid,nodev,noexec\n', self.c)
        self.assertIn('opts+=",uid=0,gid=0,umask=077"', self.c)
        self.assertIn('install -d -m 0700 -o root -g root "$MNT"', self.c)
        self.assertIn('trap cleanup EXIT\n', self.c)
        self.assertIn('mount -t "$fstype" -o "$opts" "$dev" "$MNT"', self.c)

    def test_only_a_new_disk_and_one_labelled_file_system(self):
        self.assertIn('comm -13 <(printf', self.c)
        self.assertIn('die "more than one new USB disk', self.c)
        self.assertIn('LABEL=LOGSEAL\n', self.c)
        self.assertIn('die "${#found[@]} file systems labelled', self.c)
        self.assertIn('die "the drive is plugged in already', self.c)

    def test_verify_before_unmount_and_the_result_recorded(self):
        v = self.c.index('"$LOGSEAL" verify "$MNT"; rc=$?')
        self.assertLess(self.c.index('mounted=1'), v)
        self.assertIn('0) record ok', self.c)
        self.assertIn('1) record problem', self.c)
        self.assertIn("printf '%s %s\\n' \"$(date -Iseconds)\" \"$1\" > \"$tmp\"", self.c)

    def test_text_console_seen_through_sudos_pty(self):
        # sudo with use_pty: tool (pts) <- sudo monitor (pts) <- sudo (tty3) <- bash (tty3)
        m = re.search(r'^on_text_console\(\) \{\n.*?^\}\n', self.c, re.S | re.M)
        self.assertIsNotNone(m)
        self.assertIn('on_text_console "$PPID" || warn "not a text console', self.c)
        with tempfile.TemporaryDirectory() as t:
            with open(os.path.join(t, 'ps'), 'w') as f:
                f.write('#!/bin/sh\n# fake ps -o FIELD= -p PID from $PS_TABLE (pid comm tty ppid)\n'
                        'col=$(echo "$2" | tr -d =); awk -v p="$4" -v c="$col" '
                        '\'$1 == p { if (c == "comm") print $2; else if (c == "tty") print $3; '
                        'else print $4; found = 1 } END { exit !found }\' "$PS_TABLE"\n')
            os.chmod(os.path.join(t, 'ps'), 0o755)
            for table, want in (('100 sudo pts/3 99\n99 sudo tty3 50\n50 bash tty3 1\n', 0),
                                ('100 sudo pts/3 99\n99 sudo pts/0 50\n50 bash pts/0 1\n', 1),
                                ('100 bash pts/0 1\n', 1)):
                tab = os.path.join(t, 'table')
                with open(tab, 'w') as f:
                    f.write(table)
                r = subprocess.run(['bash', '-c', m.group(0) + 'on_text_console 100'],
                                   stdin=subprocess.DEVNULL, capture_output=True, text=True,
                                   env={'PATH': t + ':/usr/bin:/bin', 'PS_TABLE': tab})
                self.assertEqual(r.returncode, want, (table, r.stderr))

    def test_ascii_bash_syntax(self):
        self.c.encode('ascii')
        r = subprocess.run(['bash', '-n', CHECK], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == '__main__':
    unittest.main()

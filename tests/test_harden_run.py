#
# tests for harden-workstation.sh run behavior (stdlib + bash, no root, nothing outside a
# temp dir): file helpers change a file only when its content differs, backups only of
# what changed, a failed command stops the run with section / line / command, a summary
# at every end, no backup folder when nothing changed.
#
#   python3 -I -m unittest discover -s tests -t .
#
# The script is sourced (main runs only when executed); sections are replaced by test
# functions, so no real section runs here.
#
import os
import re
import subprocess
import tempfile
import unittest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                      'harden-workstation.sh')
ANSI = re.compile(r'\x1b\[[0-9;]*m')


def read(path):
    with open(path) as f:
        return f.read()


def write(path, text):
    with open(path, 'w') as f:
        f.write(text)


class Run(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.d = self.dir.name
        self.bk = os.path.join(self.d, 'backup')

    def tearDown(self):
        self.dir.cleanup()

    def bash(self, body):
        """source the script, BACKUP_ROOT in the temp dir, then body; (rc, output)"""
        code = (f'source "$1"; BACKUP_ROOT="{self.bk}"; APPLIED_LIST="{self.d}/applied"; '
                f'cd "{self.d}"\n{body}')
        r = subprocess.run(['bash', '-c', code, 'test', SCRIPT], capture_output=True,
                           text=True, timeout=60,
                           env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': self.d})
        return r.returncode, ANSI.sub('', r.stdout + r.stderr)

    def backups(self):
        out = []
        for root, _, files in os.walk(self.bk):
            out += [os.path.relpath(os.path.join(root, f), self.bk) for f in files]
        return sorted(out)

    def test_write_file_only_when_content_differs(self):
        f = os.path.join(self.d, 'etc', 'a.conf')
        rc, out = self.bash(f'''
            sec_sysctl()   {{ echo one | write_file "{f}" 0644; }}
            sec_modules()  {{ echo one | write_file "{f}" 0644; }}
            sec_coredump() {{ echo two | write_file "{f}" 0644; }}
            sec_journald() {{ echo two | write_file "{f}" 0600; }}
            run_sections sysctl modules coredump journald
            ''')
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'sysctl +1 change')
        self.assertRegex(out, r'modules +no change')
        self.assertRegex(out, r'coredump +1 change')
        self.assertRegex(out, r'journald +1 change')
        self.assertIn('mode 0600', out)
        self.assertEqual(read(f), 'two\n')
        self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
        # the original of the run (content "one"), not a later state
        self.assertEqual(self.backups(), [os.path.relpath(f, '/')])
        self.assertEqual(read(os.path.join(self.bk, os.path.relpath(f, '/'))), 'one\n')

    def test_second_run_no_change_no_backup_folder(self):
        f = os.path.join(self.d, 'b.conf')
        write(f, '# deny = 3\nother = 1\n')
        body = f'''
            sec_pam() {{ set_kv "{f}" deny 5; set_kv "{f}" unlock_time 900; }}
            run_sections pam
            '''
        rc, out = self.bash(body)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'pam +1 change')     # two keys, one file: one change
        self.assertEqual(read(f), 'deny = 5\nother = 1\nunlock_time = 900\n')
        self.assertEqual(read(os.path.join(self.bk, os.path.relpath(f, '/'))),
                         '# deny = 3\nother = 1\n')
        self.bk = os.path.join(self.d, 'backup2')
        rc, out = self.bash(body)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'pam +no change')
        self.assertIn('Backups: none', out)
        self.assertNotIn('Reboot recommended', out)
        self.assertFalse(os.path.exists(self.bk))

    def audit_load(self, check, enabled):
        """audit_rules_load with stand-ins: augenrules --check says `check`, auditctl -s
        says `enabled`; (rc, output, calls)"""
        calls = os.path.join(self.d, 'calls')
        rc, out = self.bash(f'''
            augenrules() {{ echo "augenrules $*" >> "{calls}"
                           [[ ${{1:-}} == --check ]] && echo "/usr/sbin/augenrules: {check}"; return 0; }}
            auditctl() {{ echo "auditctl $*" >> "{calls}"
                         case $1 in -s) echo "enabled {enabled}";; -l) seq 60 | sed 's/^/-w \\/x/';; esac; }}
            sec_audit_rules() {{ audit_rules_load; }}
            run_sections audit-rules
            ''')
        return rc, out, read(calls).splitlines() if os.path.exists(calls) else []

    def test_audit_locked_pending_is_no_change(self):
        # 2026-11-22 host: rules.d rewritten while locked; augenrules writes nothing then
        # (immutable mode), so a second run must not count audit.rules as changed
        rc, out, calls = self.audit_load('Rules have changed and should be updated', 2)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'audit-rules +no change')
        self.assertIn('loads at the next boot', out)
        self.assertEqual([c for c in calls if c.startswith('augenrules')], ['augenrules --check'])
        self.assertIn('Backups: none', out)

    def test_audit_unlocked_pending_loads(self):
        rc, out, calls = self.audit_load('Rules have changed and should be updated', 1)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'audit-rules +1 change')
        self.assertIn('augenrules --load', calls)
        self.assertIn('audit rules loaded in kernel: 60', out)

    def test_audit_same_no_load(self):
        rc, out, calls = self.audit_load('No change', 2)
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'audit-rules +no change')
        self.assertIn('rules.d = /etc/audit/audit.rules', out)
        self.assertEqual(calls, ['augenrules --check'])

    def test_failed_command_in_substitution_stops_with_place(self):
        # a missing command inside $(...) with 2>/dev/null used to end the
        # run without a word
        rc, out = self.bash('''
            sec_sysctl()  { log first; }
            sec_modules() { local have; have=$(no-such-command-x 2>/dev/null | awk '{print}'); log "not reached $have"; }
            sec_kargs()   { log never; }
            run_sections sysctl modules kargs
            ''')
        self.assertEqual(rc, 127, out)
        self.assertRegex(out, r'STOP: section modules, sec_modules line \d+, exit 127: '
                              r'have=\$\(no-such-command-x')
        self.assertEqual(out.count('STOP:'), 1, out)            # not again from the subshell
        self.assertNotIn('not reached', out)
        self.assertNotIn('never', out)
        self.assertRegex(out, r'sysctl +no change')
        self.assertRegex(out, r'modules +STOPPED \(exit 127\)')
        self.assertIn('not run: kargs', out)
        self.assertIn('Backups: none', out)

    def test_failed_function_in_pipeline_stops(self):
        write(os.path.join(self.d, 'plain'), '')      # a file, not a folder
        rc, out = self.bash(f'''
            sec_sysctl() {{ echo x | write_file "{self.d}/plain/sub/y.conf" 0644; log after; }}
            run_sections sysctl
            ''')
        self.assertNotEqual(rc, 0, out)
        self.assertRegex(out, r'STOP: section sysctl, sec_sysctl line \d+')
        self.assertNotIn('after', out)

    def test_die_shows_stopped_section(self):
        rc, out = self.bash('''
            sec_sysctl() { die "PTRACE_SCOPE must be 1, 2 or 3"; }
            sec_modules() { :; }
            run_sections sysctl modules
            ''')
        self.assertEqual(rc, 1, out)
        self.assertIn('PTRACE_SCOPE must be', out)
        self.assertRegex(out, r'sysctl +STOPPED \(exit 1\)')
        self.assertIn('not run: modules', out)

    def test_applied_list(self):
        # every section that ran to the end, once, sorted; a stopped one is not on it;
        # a second run leaves the file as it is (harden-check reads it)
        lst = os.path.join(self.d, 'applied')
        rc, out = self.bash('''
            sec_sysctl()  { :; }
            sec_modules() { :; }
            run_sections sysctl modules
            ''')
        self.assertEqual(rc, 0, out)
        lines = read(lst).splitlines()
        self.assertTrue(lines[0].startswith('#'))
        self.assertEqual(lines[1:], ['modules', 'sysctl'])
        mtime = os.stat(lst).st_mtime_ns
        rc, out = self.bash('''
            sec_sysctl() { :; }
            sec_kargs()  { die "stopped"; }
            run_sections sysctl kargs
            ''')
        self.assertEqual(rc, 1, out)
        self.assertEqual(read(lst).splitlines()[1:], ['modules', 'sysctl'])
        self.assertEqual(os.stat(lst).st_mtime_ns, mtime)
        rc, out = self.bash('''
            sec_coredump() { :; }
            run_sections coredump
            ''')
        self.assertEqual(read(lst).splitlines()[1:], ['coredump', 'modules', 'sysctl'])
        self.assertEqual(os.stat(lst).st_mode & 0o777, 0o644)

    def test_handled_failures_do_not_stop(self):
        rc, out = self.bash('''
            sec_sysctl() {
              if false; then :; fi
              false || true
              x=$(false || true)
              [[ $(false | cat) == y ]] || log "condition ok"
              if ! command -v no-such-command-x >/dev/null; then log "missing tool: skipped"; fi
            }
            run_sections sysctl
            ''')
        self.assertEqual(rc, 0, out)
        self.assertNotIn('STOP', out)
        self.assertIn('condition ok', out)
        self.assertRegex(out, r'sysctl +no change')


class HomeLock(Run):
    """homelock section: unused start places made + immutable, the watch's
    read access by ACL as the user. home_flag / setfacl / getfacl / runuser are
    stand-ins (flags and ACL entries in two files): nothing real is locked here. The real
    home_flag (fd walk, ioctl): class HomeFlag."""

    FAKES = r'''
        W=$(id -un)                          # the watch user: any existing name works
        HOME_WATCHER=$W
        FL="$D/flags" ACLS="$D/acls"; touch "$FL" "$ACLS"
        user_home() { echo "$D/home"; }
        runuser() { [[ $1 == -u ]] || return 9; shift 2; [[ $1 == -- ]] && shift; "$@"; }
        home_flag() { local op=$1 p=$HOME_HL${3:+/$3} q=$HOME_HL part; local -a parts
                      IFS=/ read -ra parts <<< "$3"
                      for part in "${parts[@]}"; do q=$q/$part
                        if [[ -L $q ]]; then echo "home_flag: $p: a link" >&2; return 1; fi; done
                      case $op in
                        get) if grep -qxF -- "$p" "$FL"; then echo i; else echo -; fi ;;
                        set) if grep -qxF -- "$p" "$FL"; then echo same
                             else echo "$p" >> "$FL"; echo changed; fi ;;
                        clear) grep -vxF -- "$p" "$FL" > "$FL.t" || true; mv "$FL.t" "$FL"
                               echo changed ;;
                      esac; }
        setfacl() { local spec=$2 p=${@: -1}; grep -qxF -- "$p" "$FL" && return 1
                    printf '%s\t%s\n' "$p" "${spec##*:}" >> "$ACLS"; }
        getfacl() { local p=${@: -1}; echo "user::rwx"
                    awk -F '\t' -v p="$p" -v w="$W" '$1 == p { e = $2 } END { if (e != "")
                      print "user:" w ":" (e == "rx" ? "r-x" : "--x") }' "$ACLS"; }
    '''

    def setUp(self):
        super().setUp()
        self.h = os.path.join(self.d, 'home')
        os.makedirs(os.path.join(self.h, '.config/systemd/user'))
        os.symlink('/dev/null', os.path.join(self.h, '.config/systemd/user/tracker.service'))
        os.makedirs(os.path.join(self.h, '.local/bin'))
        write(os.path.join(self.h, '.local/bin/tool'), 'x')
        write(os.path.join(self.h, '.bashrc'), '# mine\n')
        os.makedirs(os.path.join(self.d, 'elsewhere'))
        os.symlink(os.path.join(self.d, 'elsewhere'), os.path.join(self.h, '.bashrc.d'))

    def run_lock(self):
        return self.bash(f'''D="{self.d}"
            {self.FAKES}
            TARGET_USER=$(id -un) ADMIN_USER=""
            run_sections homelock
            ''')

    def test_lock_and_access(self):
        rc, out = self.run_lock()
        self.assertEqual(rc, 0, out)
        h = self.h
        flags = read(os.path.join(self.d, 'flags')).splitlines()
        for rel in ('.bashrc', '.profile', '.inputrc', '.config/autostart',
                    '.config/systemd/user', '.local/share/dbus-1/services', 'bin'):
            self.assertIn(os.path.join(h, rel), flags, rel)
        self.assertNotIn(os.path.join(h, '.config/systemd/user/tracker.service'), flags)
        self.assertNotIn(os.path.join(h, '.local/bin'), flags)        # in use: writable
        self.assertEqual(read(os.path.join(h, '.bashrc')), '# mine\n')  # kept as it is
        self.assertEqual(read(os.path.join(h, '.inputrc')), '$include /etc/inputrc\n')
        self.assertEqual(read(os.path.join(h, '.profile')), '')
        self.assertEqual(os.stat(os.path.join(h, '.profile')).st_mode & 0o777, 0o640)
        self.assertEqual(os.stat(os.path.join(h, '.config/autostart')).st_mode & 0o777, 0o700)
        # a link on the way: not followed, not locked, said
        self.assertIn('.bashrc.d: a link', out)
        self.assertNotIn(os.path.join(self.d, 'elsewhere'), flags)
        acls = dict(ln.split('\t') for ln in read(os.path.join(self.d, 'acls')).splitlines())
        self.assertEqual(acls[h], 'x')
        self.assertEqual(acls[os.path.join(h, '.config')], 'x')
        self.assertEqual(acls[os.path.join(h, '.local/share')], 'x')
        self.assertEqual(acls[os.path.join(h, '.config/autostart')], 'rx')
        self.assertEqual(acls[os.path.join(h, '.local/bin')], 'rx')
        self.assertEqual(acls[os.path.join(h, '.config/systemd/user')], 'rx')
        self.assertNotIn(os.path.join(h, '.bashrc'), acls)            # never on files
        self.assertNotIn(os.path.join(h, '.local/bin/tool'), acls)
        self.assertRegex(out, r'homelock +\d+ change')
        rc, out = self.run_lock()
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'homelock +no change')

    def test_no_watch_user(self):
        rc, out = self.bash(f'''D="{self.d}"
            {self.FAKES}
            HOME_WATCHER=no-such-user-x
            TARGET_USER=$(id -un) ADMIN_USER=""
            run_sections homelock
            ''')
        self.assertEqual(rc, 0, out)
        self.assertIn('ACL part skipped', out)
        self.assertEqual(read(os.path.join(self.d, 'acls')), '')
        self.assertIn(os.path.join(self.h, '.bashrc'),
                      read(os.path.join(self.d, 'flags')).splitlines())

    def test_admin_is_daily(self):
        rc, out = self.bash(f'''D="{self.d}"
            {self.FAKES}
            TARGET_USER=$(id -un) ADMIN_USER=$(id -un)
            run_sections homelock
            ''')
        self.assertEqual(rc, 0, out)
        self.assertIn("accounts section's lock", out)
        self.assertEqual(read(os.path.join(self.d, 'flags')), '')


def home_flag_py():
    """The python text between <<'PY' and PY in home_flag (run as it is)."""
    text = read(SCRIPT)
    start = text.index("home_flag() {")
    body = text[text.index("<<'PY'\n", start) + 7:]
    return body[:body.index("\nPY\n")]


class HomeFlag(unittest.TestCase):
    """home_flag: from the home down, one fd per part without following a link; a link,
    another owner, '..' or a FIFO anywhere = refused before any flag is touched
    (audit 2026-12-05: root locking by path could be sent anywhere by a swapped link)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.h = self.dir.name
        os.makedirs(os.path.join(self.h, '.config/autostart'))
        write(os.path.join(self.h, '.bashrc'), 'x\n')
        os.makedirs(os.path.join(self.h, 'elsewhere'))
        os.symlink(os.path.join(self.h, 'elsewhere'), os.path.join(self.h, 'dirlink'))
        os.symlink('/etc/passwd', os.path.join(self.h, 'filelink'))
        os.mkfifo(os.path.join(self.h, 'fifo'))
        self.py = home_flag_py()

    def tearDown(self):
        for rel in ('.bashrc', '.config/autostart'):
            self.flag('clear', rel)                       # a test that set it: undo
        self.dir.cleanup()

    def flag(self, op, rel, uid=None):
        r = subprocess.run(['python3', '-I', '-', op, str(os.getuid() if uid is None else uid),
                            self.h, rel], input=self.py, capture_output=True, text=True,
                           timeout=30)
        return r.returncode, r.stdout.strip(), r.stderr.strip()

    def test_refused(self):
        for rel, why in (('filelink', 'a link'),
                         ('dirlink/x', "not the user's folder"),
                         ('dirlink', 'a link'),
                         ('.config/../.bashrc', "'..'"),
                         ('fifo', 'not a file or folder'),
                         ('missing', 'No such file')):
            with self.subTest(rel=rel):
                rc, out, err = self.flag('set', rel)
                self.assertEqual((rc, out), (1, ''), err)
                self.assertIn(why, err)
        rc, _, err = self.flag('set', '.bashrc', uid=os.getuid() + 1)   # not the user's
        self.assertEqual(rc, 1)
        self.assertIn("not the user's folder", err)

    def test_get_set_clear(self):
        rc, out, err = self.flag('get', '.bashrc')
        if rc == 2:
            self.skipTest(f'no file flags here: {err}')
        self.assertEqual((rc, out), (0, '-'))
        rc, out, err = self.flag('set', '.bashrc')
        if rc == 2:
            self.skipTest(f'immutable needs CAP_LINUX_IMMUTABLE (root): {err}')
        self.assertEqual((rc, out), (0, 'changed'))
        self.assertEqual(self.flag('get', '.bashrc')[:2], (0, 'i'))
        self.assertEqual(self.flag('set', '.bashrc')[:2], (0, 'same'))
        self.assertEqual(self.flag('set', '.config/autostart')[:2], (0, 'changed'))
        self.assertEqual(self.flag('clear', '.config/autostart')[:2], (0, 'changed'))
        self.assertEqual(self.flag('clear', '.bashrc')[:2], (0, 'changed'))
        self.assertEqual(self.flag('get', '')[:2], (0, '-'))             # the home itself


class MicJournald(unittest.TestCase):
    """mic (MIC_DISABLE all / no) and journald: what they write; /etc paths redirected
    into the temp dir, udevadm / getfacl / setfacl / systemctl faked (calls logged)."""

    FAKES = r'''
        write_file() { local p="$D$1" t; t=$(mktemp); cat > "$t"
          if [[ -f $p ]] && cmp -s "$t" "$p"; then rm -f "$t"; return 0; fi
          mkdir -p "$(dirname "$p")"; mv "$t" "$p"; changed "$1"; }
        udevadm()   { echo "udevadm $*" >> "$D/calls"; }
        systemctl() { echo "systemctl $*" >> "$D/calls"; }
        getfacl()   { printf 'user::rw-\nuser:1000:rw-\ngroup::rw-\nmask::rw-\nother::---\n'; }
        setfacl()   { echo "setfacl $*" >> "$D/calls"; }
        : > "$D/calls"; MIC_OLD_RULE="$D/71-no-capture.rules"
    '''

    setUp, tearDown, bash = Run.setUp, Run.tearDown, Run.bash


    def test_mic_all_wireplumber_only(self):
        rc, out = self.bash(f'''D="{self.d}"
            {self.FAKES}
            MIC_DISABLE=all TARGET_USER=""
            run_sections mic
            ''')
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'mic +1 change')
        wp = read(os.path.join(self.d, 'etc/wireplumber/wireplumber.conf.d/90-disable-mic.conf'))
        self.assertIn('~alsa_input.*', wp)
        self.assertIn('~bluez_input.*', wp)
        self.assertFalse(os.path.exists(os.path.join(self.d, 'etc/udev')))
        self.assertEqual(read(os.path.join(self.d, 'calls')), '')

    def test_mic_removes_old_udev_rule_once(self):
        write(os.path.join(self.d, '71-no-capture.rules'), 'x\n')
        for want in ('2 change', 'no change'):
            rc, out = self.bash(f'''D="{self.d}"
                {self.FAKES}
                MIC_DISABLE=all TARGET_USER=""
                run_sections mic
                ''')
            self.assertEqual(rc, 0, out)
            self.assertRegex(out, r'mic +' + want)
            if want == '2 change':
                self.assertEqual(read(os.path.join(self.d, 'calls')).splitlines(),
                                 ['udevadm control --reload'])
        self.assertFalse(os.path.exists(os.path.join(self.d, '71-no-capture.rules')))
        self.assertEqual(read(os.path.join(self.d, 'calls')), '')

    def test_mic_no_writes_nothing(self):
        rc, out = self.bash(f'''D="{self.d}"
            {self.FAKES}
            MIC_DISABLE=no TARGET_USER=""
            run_sections mic
            ''')
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.d, 'etc')))
        self.assertEqual(read(os.path.join(self.d, 'calls')), '')

    def test_journald_one_month(self):
        rc, out = self.bash(f'''D="{self.d}"
            {self.FAKES}
            run_sections journald
            ''')
        self.assertEqual(rc, 0, out)
        conf = read(os.path.join(self.d, 'etc/systemd/journald.conf.d/90-cis.conf')).splitlines()
        for line in ('[Journal]', 'Storage=persistent', 'ForwardToSyslog=no',
                     'MaxRetentionSec=1month'):
            self.assertIn(line, conf)


class GnomePrivacy(unittest.TestCase):
    """gnome_privacy (LOCATION_OFF, GNOME_PRIVACY): the dconf keyfile + locks it writes,
    geoclue masked once; DCONF_DB in the temp dir, systemctl faked (unit state in a file)."""

    FAKES = r'''
        systemctl() { echo "systemctl $*" >> "$D/calls"
          case $1 in
            list-unit-files) echo "geoclue.service static" ;;
            is-enabled) cat "$D/state" ;;
            is-active) return 1 ;;
            mask) echo masked > "$D/state" ;;
          esac; }
        [[ -f $D/state ]] || echo static > "$D/state"
        : > "$D/calls"; DCONF_DB="$D/db"
        sec_gnome() { CUR_SECTION=gnome; gnome_privacy; }
    '''

    setUp, tearDown, bash = Run.setUp, Run.tearDown, Run.bash

    def run_gnome(self, loc, priv):
        return self.bash(f'''D="{self.d}"
            {self.FAKES}
            LOCATION_OFF={loc} GNOME_PRIVACY={priv}
            run_sections gnome
            ''')

    def test_both_on_then_no_change(self):
        rc, out = self.run_gnome('yes', 'yes')
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'gnome +3 change')     # keyfile, locks, geoclue masked
        kf = read(os.path.join(self.d, 'db/local.d/91-privacy'))
        for line in ('[org/gnome/system/location]', 'enabled=false', 'automatic-timezone=false',
                     'remember-recent-files=false', 'remove-old-trash-files=true',
                     'remove-old-temp-files=true', 'old-files-age=uint32 1',
                     'remember-app-usage=false', 'hide-identity=true', 'disable-microphone=true',
                     'report-technical-problems=false', 'send-software-usage-stats=false',
                     'show-in-lock-screen=false', "display-local='disabled'"):
            self.assertIn(line, kf.splitlines())
        self.assertTrue(kf.endswith("'disabled'\n"))
        locks = read(os.path.join(self.d, 'db/local.d/locks/91-privacy')).splitlines()
        self.assertEqual(len(locks), 16)
        # every lock names a key of the keyfile: /<section>/<key>
        sec, keys = '', set()
        for line in kf.splitlines():
            if line.startswith('['):
                sec = line.strip('[]')
            elif '=' in line:
                keys.add(f'/{sec}/{line.split("=")[0]}')
        self.assertEqual(set(locks), keys)
        self.assertIn('systemctl mask --now geoclue.service', read(os.path.join(self.d, 'calls')))
        self.bk = os.path.join(self.d, 'backup2')
        rc, out = self.run_gnome('yes', 'yes')
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'gnome +no change')
        self.assertNotIn('mask', read(os.path.join(self.d, 'calls')).replace('masked', ''))

    def test_privacy_only_geoclue_left(self):
        rc, out = self.run_gnome('no', 'yes')
        self.assertEqual(rc, 0, out)
        kf = read(os.path.join(self.d, 'db/local.d/91-privacy'))
        self.assertNotIn('location', kf)
        self.assertIn('remember-recent-files=false', kf)
        self.assertNotIn('mask', read(os.path.join(self.d, 'calls')))

    def test_both_off_removes_files(self):
        self.run_gnome('yes', 'yes')
        rc, out = self.run_gnome('no', 'no')
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'gnome +2 change')
        self.assertFalse(os.path.exists(os.path.join(self.d, 'db/local.d/91-privacy')))
        self.assertFalse(os.path.exists(os.path.join(self.d, 'db/local.d/locks/91-privacy')))


class GnomeXwayland(unittest.TestCase):
    """gnome_xwayland (XWAYLAND): the drop-in for the desktop session's GNOME Shell unit."""
    START = 'ExecStart=/usr/bin/gnome-shell --mode=%i\n'

    tearDown, bash = Run.tearDown, Run.bash

    def setUp(self):
        Run.setUp(self)
        for sub in ('units', 'lib'):
            os.mkdir(os.path.join(self.d, sub))
        self.unit = os.path.join(self.d, 'units/org.gnome.Shell@.service')
        self.lib = os.path.join(self.d, 'lib/libmutter-99.so.0')
        self.conf = os.path.join(self.d, 'etc/org.gnome.Shell@user.service.d/50-no-x11.conf')
        write(self.unit, '[Service]\nType=notify\n' + self.START)
        write(self.lib, 'x\0no-x11\0y')

    def run_it(self, want='off'):
        return self.bash(f'''D="{self.d}"
            USER_UNITS="$D/units" USER_UNITS_ETC="$D/etc" MUTTER_LIBS="$D/lib"
            sec_gnome() {{ CUR_SECTION=gnome; gnome_xwayland; }}
            XWAYLAND={want}
            run_sections gnome
            ''')

    def test_off_then_no_change_then_on(self):
        rc, out = self.run_it()
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'gnome +1 change')
        lines = [x for x in read(self.conf).splitlines() if not x.startswith('#')]
        self.assertEqual(lines, ['[Service]', 'ExecStart=',
                                 'ExecStart=/usr/bin/gnome-shell --mode=%i --no-x11'])
        self.assertEqual(os.stat(self.conf).st_mode & 0o777, 0o644)
        self.bk = os.path.join(self.d, 'backup2')
        rc, out = self.run_it()
        self.assertRegex(out, r'gnome +no change')
        self.bk = os.path.join(self.d, 'backup3')
        rc, out = self.run_it('on')
        self.assertEqual(rc, 0, out)
        self.assertRegex(out, r'gnome +1 change')
        self.assertFalse(os.path.exists(os.path.dirname(self.conf)))

    def test_unknown_start_line_or_no_option_is_left(self):
        good = read(self.unit)
        for text in ('[Service]\n', good + self.START, good.replace('gnome-shell', 'other')):
            write(self.unit, text)
            rc, out = self.run_it()
            self.assertIn('XWayland left as it is: no single', out)
            self.assertFalse(os.path.exists(self.conf))
        write(self.unit, good)
        write(self.lib, 'nothing')
        rc, out = self.run_it()
        self.assertIn('no option --no-x11', out)
        self.assertFalse(os.path.exists(self.conf))


class SysctlApply(unittest.TestCase):
    """sysctl_apply: the refused write of a ptrace scope already 3 is not a failure."""
    YAMA = 'sysctl: setting key "kernel.yama.ptrace_scope": Invalid argument'

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.d = self.dir.name

    def tearDown(self):
        self.dir.cleanup()

    def run_apply(self, now, want, errors, rc=1):
        scope = os.path.join(self.d, 'ptrace_scope')
        write(scope, f'{now}\n')
        lines = ''.join(f"echo '{e}' >&2; " for e in errors)
        code = (f'source "$1"; YAMA_SCOPE="{scope}"; PTRACE_SCOPE={want}\n'
                f'sysctl() {{ echo "* Applying /etc/sysctl.d/90-hardening.conf ..."; '
                f'{lines}return {rc if errors else 0}; }}\n'
                'if sysctl_apply; then echo RC=0; else echo RC=1; fi')
        r = subprocess.run(['bash', '-c', code, 'test', SCRIPT], capture_output=True,
                           text=True, timeout=60,
                           env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': self.d})
        return ANSI.sub('', r.stdout + r.stderr)

    def test_all_applied(self):
        out = self.run_apply(3, 3, [])
        self.assertIn('RC=0', out)
        self.assertNotIn('Applying', out)                  # sysctl's own lines stay quiet

    def test_scope_3_refused_again_is_expected(self):
        out = self.run_apply(3, 3, [self.YAMA, self.YAMA])  # ours + Fedora's 10-default
        self.assertIn('RC=0', out)
        self.assertIn('already 3 (one-way until reboot)', out)
        self.assertNotIn('Invalid argument', out)

    def test_other_key_failing_is_a_failure(self):
        other = 'sysctl: cannot stat /proc/sys/vm/mmap_rnd_bits: No such file or directory'
        out = self.run_apply(3, 3, [self.YAMA, other])
        self.assertIn('RC=1', out)
        self.assertIn(other, out)
        self.assertIn(self.YAMA, out)

    def test_lower_scope_wanted_while_3_is_a_failure(self):
        out = self.run_apply(3, 2, [self.YAMA])             # 2 needs a reboot first
        self.assertIn('RC=1', out)
        self.assertIn(self.YAMA, out)

    def test_refused_while_scope_not_3_is_a_failure(self):
        out = self.run_apply(1, 3, [self.YAMA])
        self.assertIn('RC=1', out)


class SysctlVerify(unittest.TestCase):
    """sysctl_verify: every key of the file live as written, else the section stops (named
    key, wanted vs live). sysctl -n is faked from a table."""
    CONF = ('# ---- Kernel ----\nkernel.kptr_restrict = 2\n'
            'kernel.yama.ptrace_scope = {scope}\n\n# comment\n'
            'net.ipv4.conf.all.rp_filter = 2\n')

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.d = self.dir.name

    def tearDown(self):
        self.dir.cleanup()

    def verify(self, live, scope=3):
        conf = os.path.join(self.d, '90-hardening.conf')
        write(conf, self.CONF.format(scope=scope))
        table = ''.join(f'{k}) echo "{v}" ;; ' for k, v in live.items())
        code = (f'source "$1"\n'
                f'sysctl() {{ [[ $1 == -n && $2 == -- ]] || return 9; case $3 in {table}'
                f'*) echo "sysctl: cannot stat /proc/sys/$3" >&2; return 255 ;; esac; }}\n'
                f'sysctl_verify "{conf}"; echo RC=$?')
        r = subprocess.run(['bash', '-c', code, 'test', SCRIPT], capture_output=True,
                           text=True, timeout=60,
                           env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': self.d})
        return r.returncode, ANSI.sub('', r.stdout + r.stderr)

    GOOD = {'kernel.kptr_restrict': '2', 'kernel.yama.ptrace_scope': '3',
            'net.ipv4.conf.all.rp_filter': '2'}

    def test_all_live(self):
        rc, out = self.verify(self.GOOD)
        self.assertEqual(rc, 0, out)
        self.assertIn('all 3 keys live as', out)

    def test_differs_or_missing_stops(self):
        live = {**self.GOOD, 'net.ipv4.conf.all.rp_filter': '1'}
        del live['kernel.kptr_restrict']
        rc, out = self.verify(live)
        self.assertEqual(rc, 1, out)
        self.assertNotIn('RC=', out)                                  # died
        self.assertIn('sysctl net.ipv4.conf.all.rp_filter: want 2, live 1', out)
        self.assertIn('sysctl kernel.kptr_restrict: not in this kernel (want 2)', out)
        self.assertIn('sysctl: 2 of 3 keys not as', out)

    def test_scope_3_until_reboot_is_a_warning(self):
        rc, out = self.verify(self.GOOD, scope=2)                     # wants 2, live 3
        self.assertEqual(rc, 0, out)
        self.assertIn('live 3 (one-way until reboot), 2 after the next boot', out)
        rc, out = self.verify({**self.GOOD, 'kernel.yama.ptrace_scope': '1'})
        self.assertEqual(rc, 1, out)                                  # weaker: a failure
        self.assertIn('want 3, live 1', out)

    def test_tabs_in_a_live_value(self):
        conf = {'kernel.kptr_restrict': '2', 'kernel.yama.ptrace_scope': '3',
                'net.ipv4.conf.all.rp_filter': '2\t'}
        rc, out = self.verify(conf)
        self.assertEqual(rc, 0, out)


if __name__ == '__main__':
    unittest.main()

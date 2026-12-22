#
# tests for the pam / su / svirt pieces of harden-workstation.sh: faillock.conf gets the
# STIG set (deny 3, fail_interval 900, unlock_time 900, silent, audit, even_deny_root, dir)
# from Fedora's commented file, twice = no change; the tally dir only with semanage and a
# faillog_t label; su's pam_wheel gate becomes requisite (new and from the old required
# line); qemu's bridge.conf becomes "deny all". The functions run on copies in a temp dir
# (paths rewritten, root tools stubbed: stdlib + bash, no root).
#
#   python3 -I -B -m unittest discover -s tests
#
import os
import re
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(HERE, 'harden-workstation.sh')
ANSI = re.compile(r'\x1b\[[0-9;]*m')

FAILLOCK_FEDORA = """# Configuration for locking the user after multiple failed
# authentication attempts.
#
# The directory where the user files with the failure records are kept.
# The default is /var/run/faillock.
# dir = /var/run/faillock
#
# Will log the user name into the system log if the user is not found.
# Enabled if option is present.
# audit
#
# Don't print informative messages.
# Enabled if option is present.
silent
#
# Deny access if the number of consecutive authentication failures
# for this user during the recent interval exceeds n tries.
# The default is 3.
deny = 5
#
# The length of the interval during which the consecutive
# authentication failures must happen for the user account
# lock out is <replaceable>n</replaceable> seconds.
# The default is 900 (15 minutes).
fail_interval = 900
#
# The access will be re-enabled after n seconds after the lock out.
# The value 0 has the same meaning as value `never` - the access
# will not be re-enabled without resetting the faillock
# entries by the `faillock` command.
# The default is 600 (10 minutes).
unlock_time = 900
#
# Root account can become locked as well as regular accounts.
# Enabled if option is present.
# even_deny_root
#
# This option implies the `even_deny_root` option.
# Allow access after n seconds to root account after the
# account is locked. In case the option is not specified
# the value is the same as of the `unlock_time` option.
# root_unlock_time = 900
"""

SU_FEDORA = """#%PAM-1.0
auth\t\trequired\tpam_env.so
auth\t\tsufficient\tpam_rootok.so
# Uncomment the following line to implicitly trust users in the "wheel" group.
#auth\t\tsufficient\tpam_wheel.so trust use_uid
# Uncomment the following line to require a user to be in the "wheel" group.
#auth\t\trequired\tpam_wheel.so use_uid
auth\t\tsubstack\tsystem-auth
auth\t\tinclude\t\tpostlogin
account\t\tsufficient\tpam_succeed_if.so uid = 0 use_uid quiet
account\t\tinclude\t\tsystem-auth
"""


class Pieces(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def bash(self, body, subst=()):
        """source the script; functions named in subst get their paths rewritten"""
        fix = ''.join(
            f'eval "$(declare -f {fn} | sed "s|{old}|{new}|g")"\n' for fn, old, new in subst)
        code = (f'source "$1"; BACKUP_ROOT="{self.d}/bk"; APPLIED_LIST="{self.d}/applied"\n'
                f'CHANGE_LOG="{self.d}/changes"; : > "$CHANGE_LOG"; CUR_SECTION=test\n'
                f'restorecon() {{ :; }}\n{fix}{body}')
        r = subprocess.run(['bash', '-c', code, 'test', SCRIPT], capture_output=True,
                           text=True, timeout=60,
                           env={'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'HOME': self.d})
        return r.returncode, ANSI.sub('', r.stdout + r.stderr)

    def read(self, name):
        with open(os.path.join(self.d, name)) as f:
            return f.read()

    def write(self, name, text):
        with open(os.path.join(self.d, name), 'w') as f:
            f.write(text)

    def changes(self):
        return self.read('changes').splitlines()

    # --- faillock ---------------------------------------------------------------------

    def faillock_body(self, semanage=True, label='faillog_t'):
        fl = f'{self.d}/faillock.conf'
        tally = f'{self.d}/var/log/faillock'
        stubs = (f'semanage() {{ echo "semanage $*" >> "{self.d}/semanage.log"; }}\n'
                 if semanage else 'command() { [[ $2 == semanage ]] && return 1; builtin command "$@"; }\n')
        stubs += (f'stat() {{ if [[ $1 == -c && $2 == %C ]]; then echo "system_u:object_r:{label}:s0"; '
                  f'else /usr/bin/stat "$@"; fi; }}\n'
                  'set_owner_mode() { :; }\n'
                  'install() { /usr/bin/install -d "${@: -1}"; }\n')
        return stubs + f'''
FAILLOCK_DIR="{tally}"
for w in silent audit even_deny_root; do set_flag "{fl}" "$w"; done
set_kv "{fl}" deny "$FAILLOCK_DENY"
set_kv "{fl}" fail_interval 900
set_kv "{fl}" unlock_time 900
faillock_dir "{fl}"
'''

    def run_faillock(self, **kw):
        # the /var check of faillock_dir relaxed for the temp dir (tested on its own below)
        return self.bash(self.faillock_body(**kw),
                         subst=[('faillock_dir', r'\^/var/\[a-z/\]+[$]', '.')])

    def test_faillock_stig_set_and_no_change_twice(self):
        self.write('faillock.conf', FAILLOCK_FEDORA)
        rc, out = self.run_faillock()
        self.assertEqual(rc, 0, out)
        conf = self.read('faillock.conf')
        live = [x for x in conf.splitlines() if x and not x.startswith('#')]
        self.assertEqual(sorted(live), sorted([
            'silent', 'audit', 'even_deny_root', 'deny = 3', 'fail_interval = 900',
            'unlock_time = 900', f'dir = {self.d}/var/log/faillock']))
        self.assertIn('# root_unlock_time = 900', conf)       # comments stay
        self.assertTrue(os.path.isdir(os.path.join(self.d, 'var/log/faillock')))
        self.assertIn('fcontext -a -t faillog_t', self.read('semanage.log'))
        # second run: nothing changes in the file
        os.remove(os.path.join(self.d, 'changes'))
        rc, out = self.run_faillock()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.read('faillock.conf'), conf)
        self.assertFalse([c for c in self.changes() if 'faillock.conf' in c], self.changes())

    def test_no_semanage_keeps_default_dir(self):
        self.write('faillock.conf', FAILLOCK_FEDORA)
        rc, out = self.run_faillock(semanage=False)
        self.assertEqual(rc, 0, out)
        self.assertIn('no semanage', out)
        self.assertNotRegex(self.read('faillock.conf'), r'(?m)^dir =')
        self.assertIn('deny = 3', self.read('faillock.conf'))

    def test_label_missing_stops(self):
        self.write('faillock.conf', FAILLOCK_FEDORA)
        rc, out = self.run_faillock(label='var_log_t')
        self.assertNotEqual(rc, 0, out)
        self.assertIn('not faillog_t', out)
        self.assertNotRegex(self.read('faillock.conf'), r'(?m)^dir =')

    def test_real_dir_check(self):
        rc, out = self.bash('FAILLOCK_DIR="/tmp/x;rm"; faillock_dir /dev/null')
        self.assertNotEqual(rc, 0)
        self.assertIn('plain path under /var', out)

    def test_pam_section_uses_the_helpers(self):
        with open(SCRIPT) as f:
            s = f.read()
        body = s[s.index('sec_pam() {'):s.index('## CIS: password aging')]
        for want in ('set_kv "$fl" deny "$FAILLOCK_DENY"', 'set_kv "$fl" unlock_time 900',
                     'for w in silent audit even_deny_root', 'faillock_dir "$fl"'):
            self.assertIn(want, body)
        self.assertIn('FAILLOCK_DENY=3 ', s)
        self.assertIn('-w /var/log/faillock -p wa -k logins', s)
        self.assertNotIn('-w /var/run/faillock', s)

    # --- su ---------------------------------------------------------------------------

    def su(self, start):
        self.write('su', start)
        stubs = ('getent() { [[ $1 == group ]] && echo "sugroup:x:1234:"; }\n'
                 'groupadd() { :; }\n')
        return self.bash(stubs + 'sec_su', subst=[('sec_su', '/etc/pam.d/su', f'{self.d}/su')])

    def gate_lines(self):
        return [x for x in self.read('su').splitlines() if 'pam_wheel' in x and not x.startswith('#')]

    def test_su_new_gate_requisite_after_rootok(self):
        rc, out = self.su(SU_FEDORA)
        self.assertEqual(rc, 0, out)
        lines = self.read('su').splitlines()
        i = next(n for n, x in enumerate(lines) if 'pam_rootok' in x)
        self.assertRegex(lines[i + 1], r'^auth\s+requisite\s+pam_wheel\.so use_uid group=sugroup$')
        self.assertEqual(len(self.gate_lines()), 1)

    def test_su_old_required_becomes_requisite(self):
        old = SU_FEDORA.replace('auth\t\tsufficient\tpam_rootok.so\n',
                                'auth\t\tsufficient\tpam_rootok.so\n'
                                'auth            required        pam_wheel.so use_uid group=sugroup\n')
        rc, out = self.su(old)
        self.assertEqual(rc, 0, out)
        g = self.gate_lines()
        self.assertEqual(len(g), 1, g)
        self.assertRegex(g[0], r'^auth\s+requisite\s+pam_wheel\.so use_uid group=sugroup$')
        rc, out = self.su(self.read('su'))                    # second run
        self.assertIn('already restricted (requisite)', out)

    # --- small cleanups (2026-12-22) ------------------------------------------------

    def test_mdns_off_with_avahi_masked(self):
        stubs = (f'authselect() {{ echo "authselect $*" >> "{self.d}/as.log"; '
                 'case $1 in check) return 0;; current) echo "local with-faillock with-pwhistory '
                 'without-nullok with-mdns4";; list-features) printf "%s\\n" with-faillock;; esac; }\n'
                 'set_kv() { :; }; set_flag() { :; }; faillock_dir() { :; }\n'
                 'commit_file() { rm -f "$2"; }\n')
        # the section's files in the temp dir: a machine without them (the CI) is the same
        here = [('sec_pam', '/etc/security', self.d)]
        self.write('pwquality.conf', '# enforce_for_root\n')
        rc, out = self.bash(stubs + 'DISABLE_AVAHI=yes; sec_pam', subst=here)
        self.assertEqual(rc, 0, out)
        log = self.read('as.log')
        self.assertIn('authselect disable-feature with-mdns4', log)
        self.assertNotIn('disable-feature with-mdns6', log)           # not on: left alone
        self.assertIn('authselect apply-changes', log)
        self.assertIn('\nenforce_for_root\n', self.read('pwquality.conf'))
        os.remove(os.path.join(self.d, 'as.log'))
        rc, out = self.bash(stubs + 'DISABLE_AVAHI=no; sec_pam', subst=here)
        self.assertEqual(rc, 0, out)
        self.assertNotIn('with-mdns4', self.read('as.log').replace('current', ''))

    def test_dns_sd_and_mpris_in_the_script(self):
        with open(SCRIPT) as f:
            s = f.read()
        priv = s[s.index('gnome_privacy() {'):s.index('sec_gnome() {')]
        self.assertIn("[org/gnome/system/dns-sd]\ndisplay-local='disabled'", priv)
        self.assertIn('/org/gnome/system/dns-sd/display-local\n', priv)
        self.assertNotIn('dns_sd', priv)      # gvfs schema org.gnome.system.dns_sd: path dns-sd
        svc = s[s.index('sec_services() {'):s.index('sec_guesttools() {')]
        self.assertIn('systemctl --global mask mpris-proxy.service', svc)
        self.assertLess(svc.index('DISABLE_BLUETOOTH'), svc.index('mpris-proxy'))
        mp = svc[svc.index('# mpris-proxy'):]
        self.assertIn('$(unit_state bluetooth.service) != enabled', mp.split('then')[0])
        self.assertNotIn('fi\n  fi\n', mp[:mp.index('could not mask')])   # not inside the decision

    # --- guesttools: unused packages ---------------------------------------------------

    def guesttools(self, virt, extra=''):
        return self.bash(
            'command() { return 0; }; systemd-detect-virt() { echo ' + virt + '; }\n'
            'rpm() { case "$*" in *--whatrequires*) echo "no package requires x";;\n'
            '  "-q --provides"*|-ql*) ;; "-q ibus-typing-booster"|"-q spice-vdagent") ;; *) return 1;; esac; }\n'
            'rpm-ostree() { if [[ $1 == status ]]; then echo "{\\"deployments\\":[{}]}"; else echo "OSTREE $*" >&2; fi; }\n'
            + extra + 'sec_guesttools')

    def test_unused_packages_removed(self):
        rc, out = self.guesttools('none')
        self.assertEqual(rc, 0, out)
        self.assertIn('OSTREE override remove ibus-typing-booster spice-vdagent', out)

    def test_unused_packages_in_a_vm(self):
        rc, out = self.guesttools('kvm')
        self.assertIn('guest tools kept', out)
        self.assertRegex(out, r'OSTREE override remove ibus-typing-booster\n')

    def test_both_lists_empty(self):
        rc, out = self.guesttools('none', 'GUEST_TOOLS=(); UNUSED_PACKAGES=()\n')
        self.assertEqual(rc, 0, out)
        self.assertNotIn('OSTREE', out)

    # --- qemu bridge helper -----------------------------------------------------------

    def test_bridge_acl_deny_all(self):
        self.write('bridge.conf', 'allow virbr0\n')
        os.chmod(os.path.join(self.d, 'bridge.conf'), 0o640)
        sub = [('bridge_acl', '/etc/qemu/bridge.conf', f'{self.d}/bridge.conf')]
        rc, out = self.bash('bridge_acl', subst=sub)
        self.assertEqual(rc, 0, out)
        live = [x for x in self.read('bridge.conf').splitlines() if x and not x.startswith('#')]
        self.assertEqual(live, ['deny all'])
        self.assertEqual(os.stat(os.path.join(self.d, 'bridge.conf')).st_mode & 0o777, 0o640)
        os.remove(os.path.join(self.d, 'changes'))
        rc, out = self.bash('bridge_acl', subst=sub)
        self.assertEqual(self.changes(), [])

    def test_bridge_acl_missing_file(self):
        rc, out = self.bash('bridge_acl', subst=[('bridge_acl', '/etc/qemu/bridge.conf',
                                                  f'{self.d}/none.conf')])
        self.assertEqual(rc, 0, out)
        self.assertIn('nothing to do', out)
        self.assertFalse(os.path.exists(os.path.join(self.d, 'none.conf')))

    def test_svirt_calls_bridge_acl(self):
        with open(SCRIPT) as f:
            s = f.read()
        body = s[s.index('sec_svirt() {'):s.index('## Not CIS. USBGuard')]
        self.assertIn('  bridge_acl ', body)
        self.assertLess(body.index('  bridge_acl '), body.index('selinuxenabled'))


if __name__ == '__main__':
    unittest.main()

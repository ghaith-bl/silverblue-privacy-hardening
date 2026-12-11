# browsevm: throwaway VM for random links

Status: step 1 (network) in `harden-workstation.sh browsevm`; step 2 (base image) in
`browsevm/browsevm.sh build`; step 3 (domain, unit, polkit rule, launcher) in
`browsevm/browsevm.sh install`; step 4 (checks) in `browsevm/browsevm.sh report` and the
list below; updates in `browsevm/browsevm.sh update` + a timer (boot, every 6 h). README,
deviations, rollback, verification rows: done (2026-11-17). Viewer relay + sandbox:
beta (2026-11-18).

## Goal
- random links kept away from the daily user's files and the system: an exploit must
  escape the browser, the guest kernel and QEMU (sVirt, below) first
- a browser only (Mullvad Browser or Brave, chosen per start), sound on, 4 GiB RAM, CPU
  graphics (no GPU)
- nothing leaves the VM: no clipboard, no shared folder, no USB, no file export
- refs: NIST SP 800-53 SC-44 (detonation chambers), SC-39 (process isolation), AC-6;
  CIS Controls v8.1 Control 9 (email and web browser protections); Qubes OS disposable VMs

## Why a VM, not a third user
- a third user = DAC on the same kernel: browser exploit + kernel LPE = the whole host
- VM: the exploit must also escape QEMU, and lands in `svirt_t` with its own MCS
  category (sVirt), as user `qemu`: no access to the homes, /etc, other VM disks
- `qemu:///system` only. GNOME Boxes / `qemu:///session`: QEMU runs as the daily user,
  an escape = the daily user's files

## Shape
- guest: Fedora minimal + `cage` (Wayland kiosk) + one browser full screen, auto login of
  a user without sudo: Mullvad Browser (as shipped, security level Safer) or Brave
  (managed policies), the host picks per start (two app grid entries). Nothing else
- disk: base image `/var/lib/libvirt/images/browsevm-base.qcow2`, never the VM's own
  disk. The VM runs on a qcow2 overlay made new at every start, in RAM (tmpfs), gone at
  stop: every start is clean, downloads / cookies / malware gone at power off, not
  written to the disk itself (tmpfs; its pages may go to swap, below). The base is
  read-only for the VM (SELinux label, below)
- updates: a new base built from the kept ISO (`update`, about 10 min, both browsers and
  Fedora at their newest): `browsevm-update.timer` checks 10 min after every boot and
  every 6 h, rebuilds when the base is 7 days old or a repository has a newer browser
  (below)
- 4 GiB RAM, 2 vCPU, base disk ~12 GiB
- removed: spice-vdagent / spicevmc channel (clipboard), virtiofs / 9p, USB redirection,
  smartcard, GL. Sound: ich9 + SPICE audio (the host has no capture nodes: `mic` section)
- display: SPICE on a unix socket only, never TCP

## Network (step 1, built)
- libvirt network `browse` on `virbr-browse`, the /24 of `BROWSEVM_NET` (default 192.168.123), NAT, not autostarted
- not `default`: hostfw accepts virbr0 <-> virbr0 (`fwd_vm_cross`): lab VMs reachable
- hostfw `if_vm_iso`: out to the tunnel only; no new flow to / from another bridge or the
  uplink (rule `fwd_vm_iso`, counter / log `fwd_vm_lan`). Since 2026-12-07 checked before
  established flows (a flow that began in the tunnel never leaves by the uplink when the
  tunnel goes away), nothing to `lan4` through the tunnel (the VPN gateway's resolver and
  its tcp 1337 answered the VM before, probe 2026-12-07), no IPv6 forwarded
  (firewall/docs/rules.md)
- firewalld: zone `browsevm`; policy `browsevm-to-host` REJECT with DHCP and DNS to
  192.168.123.1 only (rich rule: a service in a policy is open on every host address; the
  lab network's dnsmasq on 192.168.122.1:53 answered the VM, probe 2026-11-17);
  policy `browsevm-nat-out` ACCEPT (hostfw + Mullvad decide where). Same shape as
  libvirt's own `libvirt.zone`, `libvirt-to-host.policy`, `libvirt-nat-out.policy`
- kvmlan marks the bridge: lease + DNS with Mullvad's Allow LAN off
- DNS (2026-12-07): the network's dnsmasq has one upstream, the VPN's resolver inside the
  tunnel (`<dns><forwarder addr=...>` = `vpn_dns4` of `/etc/hostfw/local.conf`; libvirt
  writes `server=` + `no-resolv`), never the host's resolver: with the host's resolved
  as upstream, host and VM shared one cache and a page could time a lookup to learn what
  the host had looked up lately (admin facts 2026-12-07: resolved's transactions grew
  during a VM run). The VPN resolver is shared by all of the VPN's users. A new
  `vpn_dns4` (another resolver, content blocking): run the section again, VM off
- DNS rebinding (OWASP): `dnsmasq:option stop-dns-rebind` drops answers with a private /
  loopback address from upstream (a public name pointed at the VPN gateway or a LAN address).
  Second layer behind hostfw's `lan4` rule
- `stp='off'`: one VM on the bridge, no loop possible: the host's bridge code has
  nothing to learn from BPDUs the guest sends
- an existing network is defined again when one of these is missing (VM off; in use:
  the section warns and changes nothing)
- Mullvad disconnected = no internet in the VM

## Base image (step 2, built)
```
sudo browsevm/browsevm.sh build            # once; --force rebuilds (old one -> .old, after a good build)
BROWSEVM_FEDORA=44 sudo -E browsevm/browsevm.sh build   # other release
```
- machine q35 + BIOS, the same in the build and in `domain.xml`
- `virt-install --location` (Fedora Everything tree, or `--iso` a local Everything
  netinst ISO: installer from the ISO, `inst.stage2=hd:LABEL=<volume label>`, needs
  xorriso) + `browsevm/browsevm.ks` injected into the initrd (only the kickstart is
  carried over to the installed system: everything else is written from its %post),
  `--graphics none`, serial
  console on a pty logged by virtlogd to `/var/log/libvirt/qemu/browsevm-build-*.serial.log`
  (QEMU never opens a file itself), `--noreboot`; the kickstart powers off. Build domain
  undefined after, disk kept
- progress line every 20 s: minutes, disk size, last installer line (Ctrl+C: domain destroyed)
- refused while the VM runs (`browsevm@<browser>.service` active) or while any domain's
  XML names the base (a running VM: its overlay's backing file; an old definition with
  the base as its disk): stop / undefine first. Holds `/run/browsevm-build.lock` (flock):
  no VM start (`browsevm-ctl`, the launcher) while the base is being replaced
- `/run/browsevm-last-build`: path of this build's serial log (for `update`)
- before anything is touched: install tree reachable (6 tries, 10 s apart: a VPN that
  just reconnected), speed probe (`images/pxeboot/vmlinuz` of the tree; under
  `BROWSEVM_MIN_KBPS`, 200 KB/s, it stops), Mullvad's and Brave's rpm repositories
  reachable
- the install writes `browsevm-base.new.qcow2`, never the base: the base changes in one
  rename (same directory) only after a good build (build by hand: the base before ->
  `.old`). Power off, shutdown, a kill or a lost network mid-build: the base stays as it
  was; the next build (under the lock, so nothing else builds) removes the build domain
  and the new image that were left. A second build / update while one runs does nothing
  (the update holds the build lock from the moment a build is due: before 2026-12-11 a
  timer run during a build removed that build's new image). A failed run = a failed
  `browsevm-update.service`: sectop's posture row failed-units, `journalctl -u
  browsevm-update.service`
- network `browse` during the install (started and stopped again if it was off):
  packages come through Mullvad like any VM traffic
- kickstart: Fedora `@core` + cage + Xwayland + gtk3 and the other libraries a Firefox
  build needs + pipewire + mesa (CPU rendering) + DejaVu / Noto Arabic fonts + gnupg2
  (key check below); no firefox, openssh-server, qemu-guest-agent,
  spice-vdagent, plymouth. root locked, user `web` locked password, no sudo. SELinux
  enforcing, firewalld zone drop, no sshd, dnf-makecache off, journal volatile, UTC,
  no IPv6 (kernel `ipv6.disable=1`)
- guest kernel (2026-12-07): a page that reaches the guest kernel is one step from QEMU,
  so the guest gets less to work with. Kernel arguments `slab_nomerge init_on_alloc=1
  init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on debugfs=off
  ipv6.disable=1`; `/etc/sysctl.d/90-browsevm.conf`: `kernel.io_uring_disabled=2`,
  `kernel.unprivileged_bpf_disabled=1`, `vm.unprivileged_userfaultfd=0`,
  `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.kexec_load_disabled=1`,
  `kernel.yama.ptrace_scope=2`, `kernel.sysrq=0`, `dev.tty.ldisc_autoload=0` (the host's
  KSPP choices, docs/deviations.md). User namespaces stay: both browsers' sandboxes use
  them. `systemd.tty.term.console=dumb systemd.tty.term.ttyS0=dumb`: no colours, terminal
  queries or OSC 3008 marks from systemd on the serial port of report runs
- kiosk: `cage@tty1.service` (cage wiki unit, `PAMName=cage`) runs
  `/usr/local/bin/browsevm-kiosk`: the chosen browser full screen, in the foreground for as long
  as one of its processes lives (its start script may detach), then cage ends and the
  unit starts both again (`RestartSec=2`). CPU renderer (`WLR_RENDERER=pixman`), keyboard us + ara
  (Alt+Shift). `NoNewPrivileges=yes`: nothing the browser starts gains privileges through
  setuid / file capabilities. cage, Xwayland and the browser run as the confined SELinux
  user `user_u` (below). Its output goes to the journal
- crash loop (2026-12-07): `StartLimitIntervalSec=300`, `StartLimitBurst=5` on cage@,
  `OnFailure=browsevm-crashloop.service`: a page that crashes the browser to retry an
  unreliable exploit gets 5 starts in 5 minutes, then the unit fails and
  `browsevm-crashloop` powers the VM off (the window closes). Closing the browser 5
  times in 5 minutes does the same. Not in a report run (the domain has a serial port:
  `/sys/class/tty/ttyS0/type` not 0): the report must still come out and say why (first
  try with `StartLimitAction=poweroff`: the VM was off after 22 s, no report)
- files the browser writes are not programs (2026-12-07): `browsevm-sebool.service`
  (oneshot, before cage; cage `Requires=` it) sets `user_exec_content` off at every
  boot: `user_t` may not run anything from its home or /tmp (a stage-2 payload), only
  what the image installed. The boolean also carries `map` (Fedora's exec permission
  set has it, and it is the only rule giving `user_t` map on those files). Off alone
  (first try): Mullvad Browser's database shared memory and the accessibility bus's
  settings were denied (`map`), the bus aborted, and Brave did not start. The image's
  own module `browsevm_map`
  (`semodule -n -i`, CIL: `allow user_t user_home_type (file (map))`, same for
  `user_tmp_t`) gives read / write mappings back, never `execute`: execve and executable
  mappings of those files stay denied. A good build needs `BROWSEVM: selinux module
  browsevm_map installed`
- no text console on any VT: Fedora 45's console is kmscon (tty1-6), a DRM client that
  holds the display exclusively, so its login prompt was on screen instead of the kiosk
  (first start 2026-11-14). kmscon removed (or masked), `kmsconvt@` / `getty@` masked,
  logind `NAutoVTs=0`, cage `Conflicts=` both. `serial-getty@` masked too (the install's
  `console=ttyS0` stays on the kernel line: systemd started a login prompt on the serial
  port of report runs)
- browser: Mullvad Browser (the Tor Browser without Tor, made by the Tor Project with
  Mullvad; Privacy Guides' pick for anti-fingerprinting together with a VPN). Why not
  Firefox + our policy: every session here is a new profile behind the same VPN, so what
  is left to link sessions is the browser's fingerprint, and that is what this browser
  makes the same for all its users. So it is left as shipped (uBlock Origin, NoScript and
  the Mullvad extension come with it): no policy, no extra add-on of ours, one choice of
  the browser's own: the security level (below)
- installed in `%post` the way Mullvad documents it for Fedora: repo file from
  `repository.mullvad.net/rpm/stable/mullvad.repo`, `dnf install mullvad-browser`.
  Not installed = `BROWSEVM: MISSING mullvad-browser`
- signing keys pinned (2026-12-07): a key is never trusted on first use. `pin_key`
  downloads the key file the vendor's repo file names (https only), `gpg --show-keys
  --with-colons`: every primary key in it must be one of the fingerprints in the
  kickstart (`MULLVAD_FPRS`, `BRAVE_FPRS`), else nothing of that vendor is installed
  (`BROWSEVM: KEY <vendor> MISMATCH: in the file: ...; not pinned: ...`). gpg's export of
  the pinned keys (not the downloaded file: what gpg did not read as a key, e.g. another
  key format, never reaches rpm's own parser) -> `/etc/pki/rpm-gpg/browsevm-<vendor>.asc`;
  every section of the repo file then has
  `gpgcheck=1` and `gpgkey=file://` that copy only (other key lines and continuation
  lines dropped): dnf checks the packages against it. A good build needs `BROWSEVM: key
  mullvad pinned ok` and `... brave pinned ok`. Why: a compromised download server could
  otherwise ship its own key with its own packages (CWE-494). Fingerprints (checked by
  hand 2026-12-07):
  - Mullvad `A1198702FC3E0A09A9AE5B75D5A1D4F266DE8DDF`: Mullvad's code signing key
    (mullvad.net "Verifying signatures"), the key dnf imports from
    `repository.mullvad.net/rpm/mullvad-keyring.asc`
  - Brave `B2A3DCA350E67256740DF904DE4EC67BE4B0DCA0`,
    `47D32A74E9A9E013A4B4926C68D513D36A73CD96`,
    `DBF1A116C220B8C7164F98230686B78420038257` ("Brave Linux Release": what dnf imports
    from `brave-core.asc`; brave.com/signing-keys shows the key blocks, no fingerprints)
    + `D8BAD4DE7EE17AF52A834B2D0BB75829C2D4E821` (Brave's 2018 key, expired 2025)
  - a vendor's new key = the build stops (the base stays): compare the new fingerprint
    with the vendor's page, add it to the kickstart
- X11 on cage's Xwayland: the browser's own default (the Tor Project keeps Wayland off
  in it); without Xwayland the kiosk script sets `MOZ_ENABLE_WAYLAND=1`
- second browser: Brave (Chromium; fingerprint randomized per site and session instead
  of one look for everybody: more sites work, where Mullvad Browser's protections or its
  shared look break them). Installed the way Brave documents it for Fedora Atomic: repo
  file `brave-browser-rpm-release.s3.brave.com/brave-browser.repo` into
  `/etc/yum.repos.d`, `dnf install brave-browser`; key pinned the same way.
  Not installed = `BROWSEVM: MISSING brave-browser`
- Brave policies `/etc/brave/policies/managed/browsevm.json`: the host's
  `browsers/brave/policies.json` without its extension allowlist (no extension at all)
  plus `DefaultJavaScriptJitSetting` 2 and `DefaultJavaScriptOptimizerSetting` 2 (V8 JIT
  and optimizers off on every site: Brave's "Safer"; JIT off = slower JavaScript, fewer
  exploitable engine paths). Nothing sent by itself: P3A, usage ping, Web Discovery
  (sends browsing data to build Brave Search's index), metrics / crash reports, surveys
  all off; Rewards, Wallet, VPN, Leo, News, Talk, Tor windows off; Shields aggressive,
  HTTPS only, WebRTC `disable_non_proxied_udp`, no sign-in / sync / passwords / autofill.
  `DownloadRestrictions` 3: no downloads at all (no drive-by file to run later);
  `RestoreOnStartup` 5: every start opens a new tab page (a page that crashed the
  browser is not opened again by itself)
- Brave's extra filter lists (2026-12-07): five lists of Brave's own catalog on top of
  Shields aggressive: annoyances (uBO + Fanboy), tracking URLs (AdGuard), Arabic sites
  (Liste AR), social media (Fanboy), newsletter popups. No extension and no list URL of
  ours: Brave fetches them as its own components (like the default lists); the image
  has them baked in (below), Brave checks for newer ones through the tunnel at each
  start (every start = the image's data directory, fresh). No enterprise policy
  exists for them: `%post` writes `Local State` into the kiosk's data directory with
  `brave.ad_block.regional_filters` = `{<list uuid>: {"enabled": true}}` (pref name from
  brave-core `prefs::kAdBlockRegionalFilters`, UUIDs from brave/adblock-resources
  `filter_lists/list_catalog.json`)
- when the lists are there: Brave starts its ad-block service at the first web page
  (brave-core `ad_block_service()` is made on first use, not at startup), then fetches
  the list catalog, then the lists (default ones included), one download after the
  other: admin 126 measured the default list 240 s after Brave's start, the extra lists
  250 s. Every start begins from the image, so without more about 4 minutes of every
  session had no lists
- the lists baked into the image (2026-12-10): `%post` runs Brave once, headless as
  `web`, on a page of its own (`http://127.0.0.1:8417/`, python3's `http.server` on a
  temp dir: nothing from the web is rendered) until the 8 lists the report checks are
  in and no other list came for two more steps (at most 600 s); then the newest version
  directory of every list of Brave's catalog that is in goes into the kiosk's data
  directory, the rest of that run is deleted. Chromium's component installer takes the
  highest version directory with a manifest it finds there (`component_installer.cc`
  `SelectComponentVersion`; Brave's `VerifyInstallation` accepts it), so Brave loads
  the lists from disk at its first page and still checks for newer ones (at most 7
  days old: the base is rebuilt weekly). The files were checked by Chromium on download
  (CRX signature, Brave's key hash per list). `--no-sandbox` for this one run only: the
  install chroot allows no user namespaces (`unshare(2)`: EPERM in a chroot), and the
  page is ours. Build line `brave lists baked: <n> components, checked ones <n> of 8
  (<s> s)`; a failed bake does not stop the build (the lists then come at run time, as
  before). The list: `/usr/local/share/browsevm/brave-lists-baked` (`<component id>
  <version>` per list); the build takes about 5 minutes longer
- Brave in the kiosk: `brave-browser --no-first-run --no-default-browser-check
  --disable-gpu --ozone-platform=x11 --user-data-dir=/home/web/.browsevm/brave` (Wayland
  without Xwayland), throwaway like the rest. Its sandbox: user namespaces (the setuid
  helper is useless under `NoNewPrivileges`)
- which one: `browsevm-select.service` (root, before cage) reads the SMBIOS OEM string
  `browsevm-browser mullvad|brave` (`/sys/firmware/dmi/entries/11-0/raw`, root only),
  writes `/run/browsevm-browser` (0644, for the report) and `/run/browsevm-browser.env`
  (`BROWSEVM_BROWSER=<name>`, read by systemd: cage unit `EnvironmentFile=`, the confined
  kiosk user needs no read in /run); nothing / anything else = Mullvad
- to expect: letterboxing (grey margins around the page), English for web pages asked
  at first start, a site may break under its fingerprinting protection, a black screen
  for up to a minute after the start (the browser's first start is headless, below).
  Such a site: try it in Brave

## Security level Safer
- the browser's own security level (shield icon), the Tor Project's three levels:
  Standard (shipped default), Safer (JavaScript off on non-HTTPS sites; JIT off, some
  fonts and math symbols off, audio / video click to play, everywhere), Safest (also
  JavaScript off on every site). browsevm: Safer at every start (Safest breaks most
  sites)
- NoScript (shipped) is what applies the level: it stays; its toolbar button stays
  hidden (the Tor Project's default, tor-browser#41581). A site that breaks: Brave
- Safer is a level the browser offers to all its users: who uses it looks like the others
  at Safer (a smaller crowd than Standard; the attack surface is what counts here: random
  links, JIT bugs are a common browser exploit path)
- how: the kiosk runs the browser with a fixed profile (`--profile
  /home/web/.browsevm/profile`, on the VM's throwaway disk like everything else) with a
  `user.js` (root's, read-only for the browser):
  ```
  user_pref("browser.security_level.security_slider", 2);   // 4 Standard, 2 Safer, 1 Safest
  user_pref("browser.security_level.security_custom", false);
  ```
- first start of every VM start is headless (`--headless about:blank`, closed with TERM
  once `extensions.json` is written + 8 s, KILL after 20 s more): a level set before the
  first start of a new profile was only applied after a restart (Tor forum: Tor Browser
  12.0 `user.js` not respected on first start; tor-browser#44687 in 16.0a4 changelog:
  security level needs a restart in a new profile). The window shows the second start
- changing the level by hand in the VM needs the browser's restart (Privacy Guides 2025:
  the slider is only fully applied after a restart): close the browser, cage starts it
  again with the `user.js` level (Safer). So the level in the VM is always Safer
- checked in every report run: `prefs.js` line `security_slider", 2` (below). The first
  report runs (2026-11-14) also opened a local http test page: JavaScript blocked on the
  first window of a new VM

## Mullvad Browser Extension: permissions given in the image
- shipped with the browser, on by default. Its proxy feature (Mullvad SOCKS proxy per site
  or for the browser, only inside a Mullvad tunnel) needs optional permissions: `proxy`,
  `tabs`, all sites (`<all_urls>`). Asked at first use, and every VM start is a new
  profile: it would ask in every session
- the image's profile holds `extension-preferences.json` (web, 0600):
  ```
  {"{d19a89b9-76c1-4a61-bcd4-49e8de916403}":{"permissions":["proxy","tabs"],"origins":["<all_urls>"]}}
  ```
  Firefox keeps granted optional permissions in the profile's `extension-store`; a new
  profile takes them over once from this file (the older store's format). Firefox only
  uses stored permissions the extension's manifest lists as optional (Mozilla bug
  1766915). Mullvad Browser 16.0.1 reads this file in place (no `extension-store` was
  made): proxy settings opened without a prompt (2026-11-14)
- the build prints the shipped extensions (`distribution/extensions/*.xpi`, the file
  name is the add-on ID); the report prints whether the file is still there
- the extension then reaches `api.mullvad.net` (proxy list) and `am.i.mullvad.net`
  (connection check) when its popup opens, like everywhere else
- result lines `BROWSEVM:` (browser version, missing libraries, packages yes / no, SELinux,
  zone, target, units, consoles, release) printed by the build from the serial log.
  Missing libraries = `ldd` of `libxul.so` with `LD_LIBRARY_PATH` = its own directory
  (the browser's own libraries are there; its start script sets the same path)
- base image: `/var/lib/libvirt/images/browsevm-base.qcow2`, root 0600, never booted
  for browsing

## Start / view from the daily user (step 3, built)
```
sudo rpm-ostree install virt-viewer && systemctl reboot   # remote-viewer, once
sudo DAILY_USER=<daily user> browsevm/browsevm.sh install # again after a change; VM off
```
Daily user: app grid `browsevm Mullvad` / `browsevm Brave` (or `browsevm [mullvad|brave]`
in a terminal). Window closed = VM stopped.
- domain `browsevm` (`browsevm/domain.xml`, filled in by install as
  `/etc/browsevm/domain.xml`): 4 GiB, 2 vCPU, host-passthrough CPU (below), virtio disk +
  net, virtio-gpu 1920x1080 (no GL), virtio tablet (pointer without an agent), ich9 sound with
  the output codec only + SPICE audio, virtio rng. `<controller type='usb' model='none'/>`
  (no USB, so no redirection), `<memballoon model='none'/>`, no serial console, no
  channels (vdagent, guest agent), no shares. SPICE: `<clipboard copypaste='no'/>`,
  `<filetransfer enable='no'/>`, image compression off (local socket). `<sysinfo
  type='smbios'><oemStrings><entry>browsevm-browser mullvad</entry>` + `<os><smbios
  mode='sysinfo'/>`: the browser of this start
- transient (2026-12-07): libvirt keeps no definition of the VM. Every start is `virsh
  create` of `/etc/browsevm/domain.xml` with the browser's OEM entry set; the domain is gone
  after the stop. Before, every start re-defined `/etc/libvirt/qemu/browsevm.xml` to set
  the browser, so AIDE reported that file after each session; it no longer exists, and a
  domain called `browsevm` that is defined (`shut off`) makes `browsevm-ctl` refuse to
  start (install removes an older install's definition)
- hardening of the domain (escape review 2026-12-07, measured on the host before / after):
  - no nested virtualization: `<feature policy='disable' name='vmx'/>` (and `svm`). The
    host has `kvm_intel nested=Y`; with VMX the guest's root could run VMs of its own and
    reach the host kernel's nested-VMX code, which runs outside QEMU's sandbox
  - `<pmu state='off'/>`: no performance counters in the guest (precise timing for side
    channels, PMU emulation code)
  - `<memoryBacking><nosharepages/>`: never merged with another VM's pages (KSM is off on
    this host; kept off for this VM if it is ever turned on)
  - virtio-net with `<driver name='qemu'/>`: the guest's network queues are read by QEMU
    (svirt + seccomp sandbox), not by the host kernel's vhost-net thread
  - SPICE `<jpeg compression='never'/>`, `<zlib compression='never'/>`, `<playback
    compression='off'/>`, `<streaming mode='off'/>`: raw images and raw sound only, no
    video / Opus decoder in the viewer for what the guest shows
  - pinning: `<vcpu cpuset=...>` + `<cputune><emulatorpin>` on the host CPUs whose core
    has no SMT sibling (`thread_siblings_list` of one CPU; a hybrid CPU: its efficiency
    cores, 12-19 on a 12th gen Intel laptop). The VM and QEMU's own threads never run on
    a hyperthread next to a host program; a core is still time-shared (the kernel's
    mitigations cover that). None found: not pinned, install warns.
    `BROWSEVM_CPUSET=<cpuset>|none` chooses
- CPU `host-passthrough` (decision 2026-11-17): QEMU's recommended mode when a VM is never
  live-migrated. The guest gets the host CPU's mitigation flags (`spec-ctrl`, `md-clear`,
  `ssbd`, ...) and its kernel uses them: it runs hostile code. Fingerprint: no web API
  gives the CPU model; the core count is a fixed value in Mullvad Browser and randomized
  per site and session in Brave. Code that escaped the browser can read the model in the
  guest (`/proc/cpuinfo`): a CPU type, not this laptop. `host-model` not tested: no gain
  here
- disk: `/var/lib/libvirt/browsevm-run/browsevm-run.qcow2`, a qcow2 overlay with the
  base as backing file (`qemu-img create -f qcow2 -F qcow2 -b <base>`) on a tmpfs that
  `browsevm-ctl` mounts at start (`size=2g`, nosuid, nodev, noexec, root directory
  `virt_image_t`) and unmounts at stop: what a session writes is in RAM only (tmpfs pages
  can go to swap: this is for a host whose swap is zram or encrypted), at most 2 GiB (a
  full tmpfs pauses the VM), gone with the unmount; a tmpfs left by a VM that died is
  unmounted at the next start.
  libvirt's own `<transient/>` on the base was dropped after the first run (2026-11-14):
  the base is the domain's disk there, so it kept the VM's read-write label
  (`svirt_image_t` + the VM's MCS pair, owner `qemu`) while the VM ran and after it
  stopped: a taken-over QEMU process could have changed the base for every later start
- `browsevm@.service` (instances `browsevm@mullvad`, `browsevm@brave`; oneshot,
  `RemainAfterExit`, never enabled) runs `/usr/local/sbin/browsevm-ctl` as root. start
  `<browser>`: refused while a build holds the lock or the VM runs with the other
  browser; the domain file opened once and checked through that fd (regular, root's, not
  writable by group / others), the browser into its OEM entry (`sed`), tmpfs + new
  overlay, network `browse` up if off, `/run/browsevm`, `virsh create --validate`, socket
  handed over. stop: `virsh shutdown`, destroy after 20 s (the transient domain is gone),
  tmpfs unmounted, base back to root 0600 `virt_image_t`, network down (unless a build
  uses it), `/run/browsevm` removed. A failed start leaves nothing behind. A third
  argument (another domain file) is for `report` only: the unit never passes one
- SPICE socket `/run/browsevm/spice.sock`: made by QEMU itself (user `qemu`, `svirt_t`),
  so the directory is `qemu`'s, type `qemu_var_run_t` (the type `svirt_t` may create
  sockets in; `chcon` at every start, /run is a tmpfs), mode 0750, group = the daily
  user's own group. After the start the socket gets that group and 0660, and directory +
  socket get the VM's MCS pair (read from `virsh dominfo`). The socket is changed through
  one fd opened without following a link and checked first (a socket, owner `qemu`): the
  directory is `qemu`'s, so a path could be swapped for a link to a host file between a
  test and a chmod (2026-12-03). Root and the
  daily user can connect, the QEMU process of another VM (same Unix user `qemu`, other
  pair) cannot. Who connects owns the VM's screen and keyboard, nothing on the host. No
  TCP listener, no password needed
- polkit rule `/etc/polkit-1/rules.d/60-browsevm.rules`: the daily user may `start`
  `browsevm@mullvad.service` / `browsevm@brave.service` from a local active session and
  `stop` them from anywhere (logout,
  session closing; `org.freedesktop.systemd1.manage-units`, `action.lookup("unit")`,
  `("verb")`). No other unit, no restart / enable, no libvirt group (= root-equivalent). The user name
  comes from `DAILY_USER` at install (`/etc/browsevm/view-user`), not from the repo
- `/usr/local/bin/browsevm [mullvad|brave]` (desktop entries `browsevm Mullvad`,
  `browsevm Brave`): `systemctl start browsevm@<browser>`, then `/usr/bin/remote-viewer
  --title "browsevm <browser>" --spice-disable-usbredir
  spice+unix:///run/browsevm/spice.sock` (through the relay and the sandbox below), then
  `systemctl stop` when the window closes. One window at a time (lock). A VM left
  running without a window (logout, crash of the viewer) is stopped first: every window
  is a new clean VM. While the base is rebuilt (build lock taken): a note, no start.
  Wayland only: no Wayland session = refused; the viewer gets `GDK_BACKEND=wayland` and
  no `DISPLAY`
- viewer crash on Wayland: GTK 3 ends a client with `_exit(1)` when its socket to GNOME
  Shell is full (`Gdk-Message: Error flushing display: Resource temporarily unavailable`,
  Brave on a busy page, 2026-11-15; 6 drops in 2 min on 2026-11-18 = VM stopped). Fix:
  the relay below. Kept as a second line: with that line (or `dispatching to Wayland
  display`, or the relay's `queue limit`) in the viewer's stderr and the unit still
  active, the launcher opens the viewer again on the same VM (up to 5 times in 2 min).
  Not `GDK_BACKEND=x11`: on Xwayland other X11 clients could read what is typed into the
  VM
- install removes an old `browsevm.service` (before 2026-11-15: one browser)
- the guest's size is fixed (1920x1080, no agent to resize it): the viewer scales it
- links: typed in the VM. No way to hand one over from the host (no clipboard, by design)
- GNOME asks once "Allow inhibiting shortcuts" for Remote Viewer: Allow = Alt+Tab, Super
  ... go to the VM while its window has the focus (Super+Escape gives them back)

## Viewer: relay + sandbox (beta, 2026-11-18)
What the window path carries: the VM's screen and sound to the host, keys and pointer
into the VM. Risks, in order: (1) another host program reads the keys / the screen, (2)
the viewer as a way in: it parses data the VM controls (pictures, cursor shapes, sound)
and ran as the daily user (home, network, session bus), (3) the window drops (only
availability; it fails safe: VM stopped, overlay gone). A fix for (3) may not weaken (1)
or (2).

Rejected: `GDK_BACKEND=x11` (breaks 1); bigger socket buffers for every program
(`net.core.wmem_default`: system-wide for one program, only delays the drop); a preload
library inside remote-viewer (compiler / binary in the repo, the window freezes
instead); QEMU drawing the window itself (gives `svirt_t` the desktop); another viewer /
protocol (no sound, or not packaged; same parsing risk).

Relay (`browsevm/browsevm-wlrelay.py`, installed `/usr/local/lib/browsevm/`, run with
`python3 -I`):
- why: GTK 3 calls `_exit(1)` on any `wl_display_flush()` error, EAGAIN included
  (`gdk/wayland/gdkeventsource.c`, still so on gtk-3-24 2026-10); a busy GNOME Shell
  that reads late = a full socket. Firefox ships the same kind of relay (wayland-proxy,
  Firefox 121)
- connects to GNOME Shell first, then starts the viewer with its end of a socketpair as
  `WAYLAND_SOCKET` (no path on disk: no other process can connect; `WAYLAND_DISPLAY` and
  `DISPLAY` removed: the relay is the viewer's only way to the screen). No compositor =
  the viewer is not started (no X11 fallback)
- reads both sides at once, keeps what the other side cannot take yet; bytes and fds
  passed on unchanged, never parsed (no new parser = almost no new attack surface); fds
  leave with or before their bytes, at most 28 per send (libwayland `MAX_FDS_OUT`, the
  most its receiver takes at once)
- limits per direction: 64 MiB, 8192 waiting fds: above one the viewer is ended (exit
  75, `browsevm-wlrelay: queue limit`) and the launcher opens it again
- one line at the end (stderr + the launcher's journal line): largest queue, longest
  wait per direction (= how long GNOME Shell did not read), end reason. No content
- tested off the host (2026-11-18, a libwayland 1.22 test client + compositor; the client
  exits like GTK 3 on a failed flush): compositor busy 3 s, 400000 requests (8000 with
  an fd): without the relay `Error flushing display` at once; with it no drop, every fd
  matched its request, longest wait 3.06 s. Same with the launcher + bwrap as an
  unprivileged user. Unit tests: `tests/` (CI)

Sandbox (`bwrap`, from Silverblue's base: Flatpak uses it):
- `--unshare-all --unshare-user --disable-userns --die-with-parent --new-session
  --clearenv`: own user / pid / ipc / uts / cgroup / network namespace (loopback only),
  no new user namespace inside (a common kernel exploit path), no capabilities,
  no_new_privs, no terminal to push keys into
- files: `/usr` read-only; from `/etc` only fonts, ld.so.cache, nsswitch.conf,
  localtime, pulse, crypto-policies, xdg, gtk-3.0 and a passwd / group with this user's
  own line; home = empty tmpfs (gone at the end: no recent-files list of the socket);
  `/tmp` tmpfs; `/dev` minimal (no `/dev/snd`, no `/dev/dri`: no direct sound devices,
  no GPU driver surface); no `/sys`
- sockets: the SPICE socket, the relay's fd, the viewer's own restricted sound socket
  (`$XDG_RUNTIME_DIR/pulse/browsevm`, below). No session bus (no systemd user manager,
  no Secret Service), no X11, no other runtime socket
- env: `GDK_BACKEND=wayland`, `GSETTINGS_BACKEND=memory`, `NO_AT_BRIDGE=1`,
  `GIO_USE_VFS=local`
- why so little: through the SPICE socket the viewer still talks to the VM (keys,
  pointer): a taken-over viewer could pass what it reads back into the VM, which has the
  internet. So it gets nothing worth taking
- user namespaces: already on (deviations: Flatpak, Podman, Brave); the launcher tests
  the sandbox before it starts the VM and refuses if it fails

Left (beta):
- no seccomp filter yet (Flatpak's list would be next), the viewer is still
  `unconfined_t` (an SELinux domain for it: later)
- the relay runs outside the sandbox (it must reach GNOME Shell); it only moves bytes
- GNOME Shell sees the relay's pid as the client's (app found by its app id)

Switches (per start, a note says when one is off): `BROWSEVM_RELAY=0` /
`BROWSEVM_SANDBOX=0 browsevm brave`. Every end of the viewer: `journalctl -t browsevm`
as the daily user (exit status, layers, seconds, the relay's numbers).

## Viewer sound (2026-12-07)
Before: the sandbox had the daily session's normal PulseAudio socket. A taken-over viewer
(page -> guest kernel -> QEMU -> a spice-gtk bug) could record what the host plays
(monitor sources) and load modules into pipewire-pulse: code with network sockets and
devices inside the sound server, outside any sandbox. Sound itself stays (decided
2026-11-12); now the viewer gets a socket that only plays.
- `browsevm/browsevm-pulse.conf` -> `/etc/pipewire/pipewire-pulse.conf.d/99-browsevm.conf`
  (by `browsevm.sh install`; read at pipewire-pulse's next start: log out and in once)
- `server.address`: `unix:native` (the normal socket, kept) + `{ address =
  "unix:browsevm" client.access = "restricted" max-clients = 8 }` =
  `$XDG_RUNTIME_DIR/pulse/browsevm`. pipewire-pulse sets `pipewire.client.access =
  restricted` on every client of that socket; a client cannot set or change a
  `pipewire.*` property (pipewire-pulse drops them from a client's proplist, PipeWire
  refuses changes). WirePlumber gives restricted clients `rx` only (0.5:
  `access-default.lua` / `find-default-access.lua`): they see the objects (device names,
  other programs' stream names) and play their own stream; no volume / device change, no
  moving other programs' streams
- `pulse.rules`: clients with `pipewire.client.access = "restricted"` get the quirks
  `block-record-stream` (no record stream at all: no monitor), `block-sink-volume`,
  `block-source-volume`. The file is a drop-in (`99-`): its rule comes after the default
  rules, so its quirks are the ones such a client keeps whatever names it gives itself
  (quirks of the last matching rule win)
- `pulse.allow-module-loading = false`: no client loads or unloads a module, on either
  socket (the setting is the server's, not per socket). Modules of pipewire-pulse's own
  config (`pulse.cmd`) still load. Cost: a desktop program that loads modules through
  pactl stops working (look first, as the daily user: `pactl list modules short`)
- the launcher binds only that socket into the sandbox (`PULSE_SERVER=unix:...`), also
  with `BROWSEVM_SANDBOX=0`; never the normal one. Socket missing (installed, no new
  login since): that start has no sound, a note says why
- check (as the daily user, libpulse): play on the socket = ok, record = refused
  (access denied), load-module = refused; the normal socket still plays and records,
  load-module refused there too
- left: a restricted client still sees the names of devices and of other programs'
  streams (WirePlumber's `r`); finer per-object PipeWire permissions: later

## SELinux (host)
- QEMU: `svirt_t` + a random MCS pair per start (sVirt, dynamic label), seccomp sandbox
  and private /dev from libvirt's defaults
- overlay (the VM's disk): `svirt_image_t` + that pair: this VM only, read-write
- base image: `virt_content_t` while the VM runs (libvirt's label for a backing file:
  `svirt_t` may read it, never write it), owner `qemu` for the read. At rest
  `virt_image_t`, root 0600 (`browsevm-ctl` at start and stop: libvirt does not put a
  backing file back)
- SPICE socket + its directory: `qemu_var_run_t` + the VM's MCS pair
- every VM on this host (`harden-workstation.sh svirt`): booleans `virt_use_usb` and
  `virt_use_nfs` off (policy / Fedora default: on), so no QEMU process gets a host USB
  device or a file on NFS; `security_require_confined = 1` in `/etc/libvirt/qemu.conf`:
  a domain with `<seclabel type='none'/>` is refused

## SELinux (guest): the kiosk as a confined user (2026-11-17)
- user `web` mapped to `user_u` in `%post` (`usermod -Z user_u web`): cage, Xwayland, both
  browsers, PipeWire, the user's systemd run as `user_u:user_r:user_t` (dbus-broker:
  `user_dbusd_t`). Before: `unconfined_service_t` (the unit's domain)
- user_t: no su / sudo / setuid gain (with `NoNewPrivileges` on top), no admin rights,
  own home + tmp only, no access to system files a service domain may touch
- how: `/etc/pam.d/cage` `pam_selinux.so close` ... `pam_selinux.so open`, as
  `/etc/pam.d/systemd-user` and login do. Policy (fedora-selinux selinux-policy):
  `user_u_default_contexts` maps `system_r:init_t:s0` to `user_r:user_t:s0`; `init.te`
  `userdom_transition_login_userdomain(init_t)` +
  `userdom_nnp_transition_login_userdomain(init_t)`: the transition is allowed under
  `NoNewPrivileges`; `allow login_userdomain self:user_namespace create` (both browsers'
  sandboxes)
- the tty: pam_selinux relabels tty1 `user_tty_device_t` for the session (back at close,
  like login). With `nottys` (as systemd-user) cage was refused its tty
  (`user_t -> tty_device_t {read write}`) and exited at once (trial 1)
- `user_u`, not `xguest_u`: Fedora's confined user tests run against user_u; xguest is
  made for GDM guest logins, its network only http / generic ports
  (`xguest_connect_network`)
- report: `seuser web: user_u`, `kiosk id -Z`, label of every process of `web`, tty1
  label, AVC count grouped by program / types. 2026-11-17: every process `user_t`
  (except `(sd-pam)` = `init_t`, PAM's own helper), tty1 `user_tty_device_t`
- known AVC, harmless: `Xwayland` / `glxtest` / the browser `user_t -> dma_device_t
  {read write}` on `/dev/udmabuf` (GPU buffer sharing; CPU rendering here). The rtkit
  `setsched` AVC of the unconfined kiosk is gone
- way back: `semanage login -d web` in the image (or the kickstart before 2026-11-17)
- refs: libvirt "QEMU command-line passthrough" kbase (labels: read-only
  `virt_content_t`, exclusive `svirt_image_t:s0:MCS`; seccomp), RHEL "sVirt labeling",
  selinux-policy `virt.te` (`read_files_pattern(virt_domain, virt_content_t, ...)`,
  `manage_sock_files_pattern(virt_domain, qemu_var_run_t, ...)`)

## Looking inside (report)
```
sudo browsevm/browsevm.sh report            # VM off; Mullvad Browser; about 3 min
sudo browsevm/browsevm.sh report brave      # the same with Brave
```
- nobody can log in to the VM. The image's `browsevm-report.service` (after
  `browsevm-select`) writes the kiosk's state to the first serial port once the browser's
  window is up (1-3 min after boot):
  `BROWSER <name>`, cage unit + its journal, SELinux label and no_new_privs of cage / the
  browser, X11 or Wayland, sessions, consoles, AVC denials, the browser's own section,
  network, sound cards, errors, versions
- Mullvad Browser: seconds of the headless first start (ended by TERM / KILL), its
  command line (`--profile`), `prefs.js` lines `security_level`, whether
  `extension-preferences.json` is there
- Brave: its command line, number of policy keys, the JIT / optimizer / telemetry /
  download / restore lines of the policy file, `BRAVE-PROFILE present` (its data
  directory was made); `start page: ...`; `ADBLOCK-BAKED <n> lists in the image, built
  <date>`; `ADBLOCK-FIRST-CHECK <n> s after Brave's start`; `ADBLOCK <list> enabled
  true|false|missing|always component <version>|none after <n>|- s baked <version>|-`
  (baked lists: `after` = the first check) for the list
  catalog, the resources, the default list and each extra list (an installed version =
  a version directory with its manifest.json: Chromium makes the component's directory
  already when it registers it; a report run with probes waits up to 240 s for them,
  one without opens no page and waits for none; `after` = seconds after Brave's start,
  at most 5 s late); `RENDERER pid <n> jitless yes|no seccomp <n>
  pidns-depth <n> nnp <n> exec-anon <n>|? cmdline <bytes> js-flags <...>` per renderer
  (the processes that run pages: V8 without JIT, seccomp-bpf filter = 2, own pid
  namespace = depth >= 1; exec-anon = executable memory without a file behind it, JIT
  code: 0 with `--jitless`, V8 then allocates none) and `RENDERERS <n> jitless <n>
  seccomp2 <n> own-pidns <n> jitless-without-exec <n>`. A renderer's command line is one
  string (Chromium's zygote sets it as the process title, switches joined by spaces), so
  the report looks for `--js-flags` in the joined text (admin 124 / 125 split it at NUL
  bytes and never found it). Chromium keeps JIT for brave:// and chrome-untrusted://
  pages (`IsJitDisabledForSite`: web schemes only) and starts a spare renderer before it
  knows the site (no flags): a web site's renderer shows `jitless yes`
- a report run with probes opens one web page in Brave, `https://am.i.mullvad.net/`
  (Mullvad's own check page, as the probes; written by browsevm-select to
  `/run/browsevm-start-url` when the OEM strings hold `browsevm-probe`): it starts
  Brave's ad-block service and gives the report a web site's renderer
- every report: `CAGE-LIMIT` (start limit + OnFailure of the kiosk unit), `SEBOOL
  user_exec_content --> off`, `SEMODULE browsevm_map present`, `SYSCTL <key> <value>` for
  the guest sysctl file, `CMDLINE` (kernel arguments), `IPV6 off`, `FIREWALLD active zone
  drop` (the guest's firewall still runs without IPv6), the kiosk log (cage + browser
  output, last 25 lines: why a browser ended)
- a guest that powers itself off before its report: `report` stops waiting at once
  (`the VM is 'gone' after N s, before its report`) and shows what the serial port got
- the browsing domain has no serial port: the open fails, nothing is sent. `report`
  makes a copy of `/etc/browsevm/domain.xml` with a serial port (logged by virtlogd to
  `/var/log/libvirt/qemu/browsevm-report.serial.log`) in a root-only temp folder, starts
  it with `browsevm-ctl start <browser> <copy>` (transient), prints the report and stops
  it: nothing to put back
- probes (step 4): `BROWSEVM_REPORT_PROBE="<ip>:<port> ..."` puts the targets into an
  SMBIOS OEM string of that one start (one more `<entry>` next to the browser's); the
  guest reads `/sys/firmware/dmi/entries/11-0/raw`. Per target one
  TCP connect (`PROBE lateral <target> OPEN|closed|timeout`), then 30 rounds (`PROBE round
  <n> start <epoch> mullvad-check ok|fail tcp-443 ok|fail`: `am.i.mullvad.net/connected`
  says connected, TCP to its address without DNS). The normal domain has no probe entry:
  nothing is probed. Also `PROBE rebind 10-0-0-1.sslip.io: none`: a public name whose
  answer is a private address gets no address in the VM (dnsmasq `stop-dns-rebind`)
- known lines, harmless: `virt/tdx: TDX not supported by the host platform` (kernel, no
  TDX on this CPU); AVC on `/dev/udmabuf` (SELinux (guest), above)

## Checks (step 4)
Admin, VM off. One report run with probes, then one normal start:
- QEMU `svirt_t` + its own MCS pair, overlay `svirt_image_t:<pair>` on the tmpfs, base
  `virt_content_t` while running, root 0600 `virt_image_t` + same sha256 after, tmpfs and
  `/run/browsevm` gone after the stop (`ps -Z`, `ls -Z`, `findmnt`, `sha256sum`)
- no clipboard: live XML has `<clipboard copypaste='no'/>`, `<filetransfer
  enable='no'/>`, no `<channel>`, no `<redirdev>`, USB controller `none`; QEMU's
  `-spice` has `disable-copy-paste=on`, `disable-agent-file-xfer=on`; no `spicevmc` /
  `vdagent` on its command line. In the guest: no spice-vdagent (`pkg spice-vdagent no`)
- lab VMs / LAN / host unreachable: probes to the host on `virbr-browse` (22), the host on
  `virbr0` (22, 53), every running lab VM (22, 53, 80), the LAN gateway (80): none `OPEN`;
  192.168.123.1:53 `OPEN` (its own DNS). 2026-11-17 with `virbr0` up and lab VM running:
  only the lab network's DNS answered -> DNS rule (Network, above), then `closed`. hostfw counter
  `fwd_vm_lan` grows (forwarded tries), `tcpdump` on `virbr0`: no packet from the
  browse /24
- Mullvad disconnect = no internet: the host disconnects after round 4 and connects after
  round 10: rounds that start while disconnected all `fail fail`, rounds before `ok`, an
  `ok` again after the connect. hostfw `fwd_vm_new` grows with the VM's flows
- sectop: the firewall screen shows the VM's flows (`fwd_vm_new` lines from the browse
  /24, the counter card); looked at by hand during a session
- security level: `security_slider", 2` in `prefs.js` (2026-11-14 also: the http test
  page stayed green on the first window)
- Mullvad extension: in a session its proxy settings open without a permission prompt
- Brave: `BROWSER brave`, `BRAVE-PROFILE present`, policy lines JIT / optimizer 2,
  telemetry false; screenshot = Brave's new tab page

## Updates
```
sudo browsevm/browsevm.sh update                 # now; the base untouched if it fails
sudo browsevm/browsevm.sh update --if-older 7    # only when the base is 7 days old
sudo browsevm/browsevm.sh update --if-older 7 --if-newer   # ... or a browser is newer
sudo browsevm/browsevm.sh newest                 # repositories' newest vs the base
journalctl -u browsevm-update.service            # what the last runs did
cat /var/lib/browsevm/base.info                  # date + browser versions of the base
```
- nothing in the VM updates itself (every start is the base again): a new base is the
  update. `update` = `build --force` from the newest kept
  `Fedora-Everything-netinst-x86_64-<release>-*.iso` in `/var/lib/libvirt/images`
  (installer only; packages, both browsers and their keys from the network: always the
  newest), in a subshell, then: good (rc 0, `post done`, both browser lines, neither
  browser older than in the base before) = the new image renamed onto the base, the
  base before deleted, `base.info` written, versions before / now printed; not good =
  the new image deleted, the base not touched
- older than before = not good: a repository or mirror serving an old version that is
  still signed (a downgrade / freeze attack) would otherwise put a browser with known
  holes back. Compared as rpm compares versions (`rpmvercmp`, `~` / `^`), without the
  epoch (`rpm -q` in `base.info` has none; neither repository sets one)
- how fast a fixed browser reaches the VM: at the next check (10 min after a boot,
  else within 6 h + up to 5 min random delay), never while the VM runs (`update` skips
  a VM in use and leaves `/run/browsevm-update-pending`; `browsevm@.service`
  `ExecStopPost` starts the update when the window closes, so the new base may be
  building then and the next start waits for it). Close the VM when done
- `--if-older N`: the age from `base.info` (`built <epoch>`), else the file's mtime;
  younger = exit 0. Another build / update running = exit 0. VM in use = exit 0 and
  `/run/browsevm-update-pending` (again when the VM's window closes)
- `--if-newer` (with `--if-older`): a base younger than N days is still rebuilt when a
  repository has a newer browser. `browsevm-version.py newest` reads, for each browser,
  what dnf reads: the repo file (the kickstart's URL), `repodata/repomd.xml`, the primary
  list (its sha256 from `repomd.xml` checked; gzip, xz, bz2 or zstd: Mullvad's is zstd,
  read with Python 3.14's `compression.zstd`); https only, redirects too; size limits
  (64 MiB download, 512 MiB unpacked). About 1-3 MB per check through the tunnel. It runs as
  nobody (`setpriv`: no capabilities, no new privileges, no groups, empty environment;
  the program on stdin, so no file access). The answer only decides when to build: a
  wrong "newer" costs one build, a wrong "same" waits for the 7 days; signatures are
  checked by dnf inside the build as before. A failed check (network, metadata) warns,
  nothing else. The browsers' updates reach the VM within hours instead of a week
- `browsevm-update.timer`: `OnBootSec=10min`, `OnUnitActiveSec=6h` (time asleep does not
  count), `OnCalendar=*-*-* 00/6:00:00` (a slot passed while asleep runs at the wake),
  `RandomizedDelaySec=5min`: a laptop on for a few hours at a time is checked at each
  start -> `browsevm-update.service` (oneshot, `Nice=10`, idle I/O,
  `TimeoutStartSec=3h`) runs `/usr/local/lib/browsevm/browsevm.sh update --if-older 7
  --if-newer`: the root-owned copy that `install` puts there (with the kickstart and
  `browsevm-version.py`), never the repo in a home. Enabled by `install`; off: `sudo systemctl disable --now browsevm-update.timer`
- Mullvad settings are not touched: the build runs with DAITA / multihop on (slower; under
  `BROWSEVM_MIN_KBPS` it stops before anything is replaced and the next check tries again)
- a new Fedora release: put its netinst ISO into `/var/lib/libvirt/images`, set
  `BROWSEVM_FEDORA` (or the default in `browsevm.sh`), install again

## Residual risk
- QEMU / KVM escape + SELinux bypass; CPU side channels
- what is typed in the VM browser is seen there: no logins to real accounts
- a needed file has no way out (by design)
- the viewer (beta layers): see "Viewer: relay + sandbox" and "Viewer sound" (no seccomp
  yet; the sound socket shows device / stream names)
- limits of the 2026-12-07 escape review: the guest kernel and QEMU stay the attack path
  to the host (svirt, seccomp, no nested VMX / PMU / vhost / shared pages, pinned to cores
  without an SMT sibling: less, not nothing); the VM's exit address is the host's VPN
  exit; a browser fix reaches the VM at the next daily run (Updates); Brave's filter lists
  and both browsers come from their vendors' servers (signatures checked, keys pinned);
  the build runs Brave once without its sandbox (headless, on a local page of ours, to
  fetch the lists)

## Steps
1. network: `browse`, firewalld zone + policies, hostfw `if_vm_iso`, kvmlan (done)
2. base image: unattended Fedora minimal install (kickstart), cage + Mullvad Browser (done)
3. domain XML (overlay disk, removed devices, sound), unit, polkit rule, desktop file
   (done)
4. checks: `ps -Z` (svirt_t + MCS), overlay gone after shutdown, no clipboard, sectop flows,
   lab VM and LAN unreachable, Mullvad disconnect = no internet (list above) (done)
5. Brave as the second browser, `update` + daily timer (2026-11-15)
6. README, deviations, rollback, verification rows; kiosk as `user_u`; DNS to its own
   bridge only (2026-11-17)
7. viewer: Wayland relay + bwrap sandbox, beta (2026-11-18)
8. escape review (2026-12-07): forward rules before established flows, no private
   addresses through the tunnel, DNS straight to the VPN's resolver + rebind block, no
   nested VMX / PMU / shared pages / vhost, raw SPICE, pinned cores, transient domain;
   image: guest kernel settings, pinned vendor keys, crash limit, no downloads, no exec
   from home / tmp, Brave's extra filter lists, renderer checks; viewer's restricted
   sound socket

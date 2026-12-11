# browsevm.ks - unattended install of the browsevm base image (Fedora minimal + cage
# kiosk + Mullvad Browser + Brave, one of them per start). Used by browsevm.sh build, which fills the release (@...@)
# and injects this file into the installer's initrd (only the kickstart is carried over
# to the installed system, so everything else is written from %post).
# Nothing here is a secret: the only user has a locked password and no sudo.

text
lang en_US.UTF-8
keyboard us
timezone Etc/UTC --utc
network --bootproto=dhcp --device=link --activate --hostname=browsevm --noipv6
url --mirrorlist=https://mirrors.fedoraproject.org/mirrorlist?repo=fedora-@FEDORA@&arch=x86_64
repo --name=updates --mirrorlist=https://mirrors.fedoraproject.org/mirrorlist?repo=updates-released-f@FEDORA@&arch=x86_64
rootpw --lock
user --name=web --lock --gecos="browsevm"
selinux --enforcing
firewall --enabled
# guest kernel (every attack on the host starts here): no slab merging, memory zeroed on
# alloc / free, page allocator shuffled, kernel stack offset random per syscall, no
# debugfs, no IPv6 at all. TERM dumb on the console and the serial port: no colours,
# terminal queries or OSC 3008 marks from systemd in report runs (the browsing domain has
# no serial port)
bootloader --timeout=1 --append="quiet slab_nomerge init_on_alloc=1 init_on_free=1 page_alloc.shuffle=1 randomize_kstack_offset=on debugfs=off ipv6.disable=1 systemd.tty.term.console=dumb systemd.tty.term.ttyS0=dumb"
zerombr
clearpart --all --initlabel
autopart --type=plain --nohome --noswap
poweroff

%packages
@core
cage
xorg-x11-server-Xwayland
gtk3
dbus-glib
libXt
libX11-xcb
alsa-lib
pulseaudio-libs
pciutils-libs
pipewire
pipewire-pulseaudio
wireplumber
mesa-dri-drivers
dejavu-sans-fonts
dejavu-serif-fonts
dejavu-sans-mono-fonts
google-noto-sans-arabic-vf-fonts
google-noto-naskh-arabic-vf-fonts
gnupg2
-openssh-server
-qemu-guest-agent
-spice-vdagent
-plymouth
%end

%post
say() { echo "BROWSEVM: $*" > /dev/ttyS0; }

# the browsers' signing keys, pinned. A key is never taken on first use: the key file
# the vendor's repo file names is downloaded once, every primary key in it must be one
# of the fingerprints below, else nothing of that vendor is installed (the build is not
# good: the base stays as it was). dnf then reads the key from that checked local copy
# only (gpgkey=file://...), gpgcheck forced on in every section of the repo file.
# A compromised download server could otherwise hand out its own key with its own
# packages. Fingerprints checked by hand 2026-12-07:
# - Mullvad: its code signing key (mullvad.net "Verifying signatures"; the same key dnf
#   imports from repository.mullvad.net/rpm/mullvad-keyring.asc)
# - Brave: the three "Brave Linux Release" keys dnf imports from brave-core.asc (Brave's
#   signing keys page shows the key blocks, no fingerprints) + Brave's 2018 key (expired
#   2025, may still be in the file). A new vendor key = the build stops: compare it with
#   the vendor's page, then add it here
KEYDIR=/etc/pki/rpm-gpg
MULLVAD_FPRS="A1198702FC3E0A09A9AE5B75D5A1D4F266DE8DDF"
BRAVE_FPRS="B2A3DCA350E67256740DF904DE4EC67BE4B0DCA0 47D32A74E9A9E013A4B4926C68D513D36A73CD96
            DBF1A116C220B8C7164F98230686B78420038257 D8BAD4DE7EE17AF52A834B2D0BB75829C2D4E821"
# $1 name, $2 repo file, $3 pinned fingerprints. 0 = $KEYDIR/browsevm-$1.asc
# holds only pinned keys and every section of the repo file points at it
pin_key() {
  local name=$1 repo=$2 pins url g f seen=0 bad="" all=""
  pins=" $(echo $3) "
  url=$(sed -n 's/^gpgkey *= *//p' "$repo" | head -n 1 | awk '{ print $1 }')
  case $url in
    https://*) ;;
    *) say "KEY $name: no https gpgkey line in the repo file"; return 1 ;;
  esac
  g=$(mktemp -d)
  if ! curl -fsSL --retry 3 --max-time 60 -o "$g/key.asc" "$url"; then
    say "KEY $name: key file not downloaded ($url)"; rm -rf "$g"; return 1
  fi
  for f in $(gpg --homedir "$g" --batch --no-autostart --with-colons --show-keys "$g/key.asc" 2>/dev/null |
             awk -F: '$1 == "pub" { p = 1; next } $1 == "fpr" && p { print $10 } { p = 0 }'); do
    seen=$((seen + 1))
    all="$all $f"
    case $pins in *" $f "*) ;; *) bad="$bad $f" ;; esac
  done
  if [ "$seen" -eq 0 ] || [ -n "$bad" ]; then
    say "KEY $name MISMATCH: in the file:${all:- none}; not pinned:${bad:- none} - nothing of $name installed"
    rm -rf "$g"; return 1
  fi
  # dnf gets gpg's export of the pinned keys, not the downloaded file: anything gpg did
  # not read as a key (another key format, extra data) never reaches rpm's own parser
  gpg --homedir "$g" --batch --no-autostart --quiet --import "$g/key.asc" 2>/dev/null &&
    gpg --homedir "$g" --batch --no-autostart --armor --export $all > "$g/pinned.asc" 2>/dev/null
  f=$(gpg --homedir "$g" --batch --no-autostart --with-colons --show-keys "$g/pinned.asc" 2>/dev/null |
      awk -F: '$1 == "pub" { p = 1; next } $1 == "fpr" && p { print $10 } { p = 0 }' | sort | tr '\n' ' ')
  if [ "$f" != "$(printf '%s\n' $all | sort | tr '\n' ' ')" ]; then
    say "KEY $name: export of the pinned keys failed (got: ${f:-nothing}) - nothing of $name installed"
    rm -rf "$g"; return 1
  fi
  install -D -m 0644 "$g/pinned.asc" "$KEYDIR/browsevm-$name.asc"
  rm -rf "$g"
  # every section: gpgcheck on, this local key only (continuation lines dropped too: a
  # second key URL could hide in one)
  sed -i -e '/^[[:space:]]/d' -e '/^gpgcheck[ =]/d' -e '/^pkg_gpgcheck[ =]/d' -e '/^gpgkey[ =]/d' \
         -e "s|^\(\[.*\]\)\$|\1\ngpgcheck=1\ngpgkey=file://$KEYDIR/browsevm-$name.asc|" "$repo"
  say "key $name pinned ok:$all"
}

# the browser: Mullvad Browser from Mullvad's own rpm repository, the way Mullvad
# documents it for Fedora (its repo file, then dnf install). Installed here with dnf so
# the package's signature is checked against the pinned key (above).
# Left as shipped except the security level (below, the kiosk's profile): any other
# setting of ours would make this browser different from everybody else's, and looking
# the same is what it is for.
mb=""
repo=/etc/yum.repos.d/mullvad.repo
if curl -fsSL --retry 3 --max-time 60 -o "$repo" https://repository.mullvad.net/rpm/stable/mullvad.repo &&
   pin_key mullvad "$repo" "$MULLVAD_FPRS"; then
  say "browser repo gpgcheck $(grep -c '^gpgcheck=1' "$repo"), key $(sed -n 's/^gpgkey=//p' "$repo" | sort -u | tr '\n' ' ')"
  dnf -y install mullvad-browser > /tmp/mullvad-install.log 2>&1
  mb=$(rpm -q mullvad-browser 2>/dev/null) || mb=""
else
  rm -f "$repo"
  echo "repo file not downloaded, or its key not a pinned one" > /tmp/mullvad-install.log
fi
if [ -n "$mb" ]; then
  say "browser $mb"
  say "browser command $(command -v mullvad-browser || echo MISSING)"
  # the browser's own libraries sit next to libxul (its start script sets the path)
  xul=$(rpm -ql mullvad-browser | grep -m1 '/libxul\.so$')
  miss=$(LD_LIBRARY_PATH=${xul%/*} ldd "$xul" 2>/dev/null | awk '/not found/ { print $1 }' | tr '\n' ' ')
  say "browser libraries missing: ${miss:-none}"
else
  say "MISSING mullvad-browser"
  tail -n 4 /tmp/mullvad-install.log | while read -r l; do say "dnf: $l"; done
fi
rm -f /tmp/mullvad-install.log

# the second browser: Brave from Brave's own rpm repository, the way Brave documents it
# for Fedora Atomic (its repo file into /etc/yum.repos.d, then install). Same rules as
# above: gpgcheck forced on, the pinned key only. Chosen per start by the host
# (browsevm-select below): more sites work in it (fingerprint randomized per site
# instead of one look for everybody).
bb=""
repo=/etc/yum.repos.d/brave-browser.repo
if curl -fsSL --retry 3 --max-time 60 -o "$repo" https://brave-browser-rpm-release.s3.brave.com/brave-browser.repo &&
   pin_key brave "$repo" "$BRAVE_FPRS"; then
  say "brave repo gpgcheck $(grep -c '^gpgcheck=1' "$repo"), key $(sed -n 's/^gpgkey=//p' "$repo" | sort -u | tr '\n' ' ')"
  dnf -y install brave-browser > /tmp/brave-install.log 2>&1
  bb=$(rpm -q brave-browser 2>/dev/null) || bb=""
else
  rm -f "$repo"
  echo "repo file not downloaded, or its key not a pinned one" > /tmp/brave-install.log
fi
if [ -n "$bb" ]; then
  say "browser $bb"
  say "brave command $(command -v brave-browser || echo MISSING)"
else
  say "MISSING brave-browser"
  tail -n 4 /tmp/brave-install.log | while read -r l; do say "dnf: $l"; done
fi
rm -f /tmp/brave-install.log

# Brave's managed policies (the host's browsers/brave/policies.json, VM edition): nothing
# sent to Brave or Google by itself (P3A, usage ping, Web Discovery, metrics / crash
# reports, surveys), its extra services off (Rewards, Wallet, VPN, Leo AI, News, Talk,
# Tor windows), Shields aggressive, no extension at all, no sign-in / sync / passwords /
# autofill. "Safer" for Brave: JavaScript JIT and V8's optimizers off on every site
# (DefaultJavaScriptJitSetting, DefaultJavaScriptOptimizerSetting = 2), HTTPS only.
# No downloads at all (DownloadRestrictions 3: no drive-by file to run later), and every
# start opens a new tab page (RestoreOnStartup 5): a page that crashed the browser is not
# opened again by itself.
mkdir -p /etc/brave/policies/managed
cat > /etc/brave/policies/managed/browsevm.json <<'POLICY'
{
  "MetricsReportingEnabled": false,
  "BraveP3AEnabled": false,
  "BraveStatsPingEnabled": false,
  "BraveWebDiscoveryEnabled": false,
  "UrlKeyedAnonymizedDataCollectionEnabled": false,
  "FeedbackSurveysEnabled": false,
  "UserFeedbackAllowed": false,
  "WebRtcEventLogCollectionAllowed": false,
  "BraveRewardsDisabled": true,
  "BraveWalletDisabled": true,
  "BraveVPNDisabled": true,
  "BraveAIChatEnabled": false,
  "BraveLocalAIEnabled": false,
  "BraveNewsDisabled": true,
  "BraveTalkDisabled": true,
  "BravePlaylistEnabled": false,
  "BraveSpeedreaderEnabled": false,
  "BraveWaybackMachineEnabled": false,
  "EmailAliasesEnabled": false,
  "TorDisabled": true,
  "PromotionsEnabled": false,
  "DefaultBraveAdblockSetting": 2,
  "DefaultBraveFingerprintingV2Setting": 3,
  "DefaultBraveHttpsUpgradeSetting": 2,
  "DefaultBraveReferrersSetting": 2,
  "BraveDeAmpEnabled": true,
  "BraveDebouncingEnabled": true,
  "BraveTrackingQueryParametersFilteringEnabled": true,
  "BraveGlobalPrivacyControlEnabled": true,
  "BraveReduceLanguageEnabled": true,
  "DefaultJavaScriptJitSetting": 2,
  "DefaultJavaScriptOptimizerSetting": 2,
  "VideoCaptureAllowed": false,
  "AudioCaptureAllowed": false,
  "ScreenCaptureAllowed": false,
  "WebRtcIPHandling": "disable_non_proxied_udp",
  "WebRtcLocalIpsAllowedUrls": [],
  "EnableMediaRouter": false,
  "DefaultGeolocationSetting": 2,
  "DefaultSensorsSetting": 2,
  "DefaultSerialGuardSetting": 2,
  "DefaultWebUsbGuardSetting": 2,
  "DefaultWebBluetoothGuardSetting": 2,
  "DefaultWebHidGuardSetting": 2,
  "DefaultFileSystemReadGuardSetting": 2,
  "DefaultFileSystemWriteGuardSetting": 2,
  "DefaultLocalFontsSetting": 2,
  "DefaultWindowManagementSetting": 2,
  "DefaultIdleDetectionSetting": 2,
  "DefaultClipboardSetting": 2,
  "DefaultNotificationsSetting": 2,
  "DefaultPopupsSetting": 2,
  "DefaultAutomaticDownloadsSetting": 2,
  "DefaultInsecureContentSetting": 2,
  "SafeBrowsingProtectionLevel": 1,
  "SafeBrowsingSurveysEnabled": false,
  "SafeBrowsingDeepScanningEnabled": false,
  "PasswordLeakDetectionEnabled": false,
  "BlockThirdPartyCookies": true,
  "HttpsOnlyMode": "force_enabled",
  "HttpsUpgradesEnabled": true,
  "DnsOverHttpsMode": "off",
  "BrowserSignin": 0,
  "SyncDisabled": true,
  "PasswordManagerEnabled": false,
  "AutofillAddressEnabled": false,
  "AutofillCreditCardEnabled": false,
  "PaymentMethodQueryEnabled": false,
  "SearchSuggestEnabled": false,
  "NetworkPredictionOptions": 2,
  "AlternateErrorPagesEnabled": false,
  "BackgroundModeEnabled": false,
  "SpellCheckServiceEnabled": false,
  "TranslateEnabled": false,
  "RemoteDebuggingAllowed": false,
  "DefaultBrowserSettingEnabled": false,
  "DownloadRestrictions": 3,
  "RestoreOnStartup": 5,
  "ExtensionInstallBlocklist": ["*"]
}
POLICY
chmod 0644 /etc/brave/policies/managed/browsevm.json
say "brave policies $(grep -c '^  "' /etc/brave/policies/managed/browsevm.json) keys, JIT $(sed -n 's/.*"DefaultJavaScriptJitSetting": *\([0-9]*\).*/\1/p' /etc/brave/policies/managed/browsevm.json) (2 = off), Web Discovery $(sed -n 's/.*"BraveWebDiscoveryEnabled": *\([a-z]*\).*/\1/p' /etc/brave/policies/managed/browsevm.json), downloads $(sed -n 's/.*"DownloadRestrictions": *\([0-9]*\).*/\1/p' /etc/brave/policies/managed/browsevm.json) (3 = none)"

# Brave's extra filter lists, from its own catalog (delivered as Brave components, like
# Shields' default lists; no extension, no list URL of ours). No enterprise policy
# exists for them: the browser's Local State says which lists are on (brave-core
# prefs::kAdBlockRegionalFilters = brave.ad_block.regional_filters, {<list uuid>:
# {"enabled": true}}). UUIDs from brave/adblock-resources filter_lists/list_catalog.json
# (2026-12-07): annoyances, tracking URLs, Arabic sites, social media, newsletter popups.
# Every start = this data directory of the image, fresh: the lists themselves are baked
# into it below, Brave checks for newer ones through the tunnel at each start.
BD=/home/web/.browsevm/brave
install -d -m 0700 -o web -g web /home/web/.browsevm "$BD"
cat > "$BD/Local State" <<'LOCALSTATE'
{"brave": {"ad_block": {"regional_filters": {
  "67E792D4-AE03-4D1A-9EDE-80E01C81F9B8": {"enabled": true},
  "E2FA7D98-0BD5-493E-8AF4-950604ADE9CB": {"enabled": true},
  "9FCEECEC-52B4-4487-8E57-8781E82C91D0": {"enabled": true},
  "7911A1CB-304E-4CDB-ABB3-E2A94A37E4DD": {"enabled": true},
  "690FF3B4-8B6B-4709-8505-FEC6643D7BD9": {"enabled": true}
}}}}
LOCALSTATE
chown web:web "$BD/Local State"
chmod 0600 "$BD/Local State"
say "brave filter lists on in Local State: $(grep -c '"enabled": true' "$BD/Local State")"

# Brave's filter lists baked into the image. Brave fetches the list catalog and then the
# lists only after its first web page, one download after the other (admin 126: the
# default list 240 s after Brave's start, the extra lists 250 s), and every start begins
# from this image: without this, about 4 minutes of every session had no lists. So Brave
# runs once here, headless as web, on a page of our own (127.0.0.1, python3's
# http.server on a temp dir: nothing from the web is rendered) until the lists are in;
# the newest version directory of each list goes into the data directory above, the
# rest of that run is thrown away. Chromium's component installer takes the highest
# version directory with a manifest it finds there (component_installer.cc
# SelectComponentVersion; Brave's VerifyInstallation accepts it), Brave still checks for
# newer lists at every start. The files were checked by Chromium on download (CRX
# signature, Brave's key hash for each list). --no-sandbox for this one run: the install
# chroot allows no user namespaces (unshare(2): EPERM in a chroot), and the page is ours.
# A failed bake does not stop the build: the lists then come at run time, as before.
# BAKE_REQ: the lists the report checks (name:component id, like its AB list)
BAKE_REQ="catalog:gkboaolpopklhgplhaaiboijnklogmbc resources:mfddibmblmbccpadfndgakiopmmhebop
default:iodkpdagapdfkphljnddpjlldadblomo annoyances:omoaeaghhgmiojkeaemjkpkmelmalbgo
tracking-urls:acjngemejiflkehbcbomjgkbfhjlgioh arabic:mpgdjfnjjmglioiflfioiappfbdbkeno
social:nbkknaieglghmocpollinelcggiehfco newsletter:kdddfellohomdnfkdhombbddhojklibj"
# comp_version <dir>: the newest installed version of a component (a version directory
# with its manifest.json; the component's directory itself exists from registration on)
comp_version() {
  local m
  for m in "$1"/*/manifest.json; do
    [ -e "$m" ] && basename "$(dirname "$m")"
  done | sort -V | tail -n 1
}
# comp_count <data dir>: how many components are installed there
comp_count() {
  local d n=0
  for d in "$1"/*/; do
    d=${d%/}
    [[ ${d##*/} =~ ^[a-p]{32}$ ]] && [ -n "$(comp_version "$d")" ] && n=$((n + 1))
  done
  echo "$n"
}
# bake_lists <warm dir> <data dir> <list file>: Brave on our page until the BAKE_REQ
# lists are in and no other list came for two more steps (the catalog's default lists),
# then every list of the catalog that is in: its newest version into <data dir>, one
# line "<component id> <version>" per list into <list file> (for the report).
# BAKE_BRAVE / BAKE_MAX / BAKE_STEP / BAKE_PORT / BAKE_USER / BAKE_TTY: for the tests.
bake_lists() {
  local w=$1 bd=$2 mk=$3 ws="$1.site" log="$1.log" cid=gkboaolpopklhgplhaaiboijnklogmbc
  local bin=${BAKE_BRAVE:-/opt/brave.com/brave/brave} max=${BAKE_MAX:-600} step=${BAKE_STEP:-10}
  local port=${BAKE_PORT:-8417} usr=${BAKE_USER:-web} tty=${BAKE_TTY:-/dev/ttyS0}
  local t=0 need="" why="" c0=-1 c1 stable=0 hs bw e id v cv ids n=0 have=0 nreq=0
  rm -rf "$w" "$ws" "$log"
  install -d -m 0700 "$w" && install -d -m 0755 "$ws" || return 1
  cp "$bd/Local State" "$w/Local State"
  chown -R "$usr:$usr" "$w" 2>/dev/null
  printf '<!doctype html><title>browsevm</title><p>browsevm build</p><img src="/x.png" alt="">\n' > "$ws/index.html"
  : > "$ws/x.png"
  setpriv --reuid="$usr" --regid="$usr" --init-groups --reset-env \
    python3 -I -m http.server --bind 127.0.0.1 --directory "$ws" "$port" > /dev/null 2>&1 &
  hs=$!
  sleep 1
  setpriv --reuid="$usr" --regid="$usr" --init-groups --reset-env \
    "$bin" --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run \
    --no-default-browser-check --user-data-dir="$w" "http://127.0.0.1:$port/" > "$log" 2>&1 &
  bw=$!
  while [ "$t" -lt "$max" ]; do
    need=""
    for e in $BAKE_REQ; do [ -n "$(comp_version "$w/${e#*:}")" ] || need="$need ${e%%:*}"; done
    c1=$(comp_count "$w")
    if [ -z "$need" ]; then
      if [ "$c1" = "$c0" ]; then stable=$((stable + 1)); else stable=0; fi
      [ "$stable" -ge 2 ] && break
    fi
    c0=$c1
    kill -0 "$bw" 2>/dev/null || { why="Brave ended by itself"; break; }
    sleep "$step"
    t=$((t + step))
    [ $((t % 60)) -eq 0 ] && echo "browsevm build: Brave's filter lists, $t s, $c1 in" > "$tty"
  done
  kill "$bw" 2>/dev/null
  for e in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do kill -0 "$bw" 2>/dev/null || break; sleep 1; done
  kill -9 "$bw" 2>/dev/null
  pkill -KILL -u "$usr" 2>/dev/null
  kill "$hs" 2>/dev/null
  wait "$bw" "$hs" 2>/dev/null
  cv=$(comp_version "$w/$cid")
  ids=$(for e in $BAKE_REQ; do echo "${e#*:}"; done
        [ -n "$cv" ] && grep -o '"component_id": *"[a-p]\{32\}"' "$w/$cid/$cv/list_catalog.json" 2>/dev/null |
          grep -o '[a-p]\{32\}')
  : > "$mk.new"
  for id in $(printf '%s\n' $ids | sort -u); do
    v=$(comp_version "$w/$id")
    [ -n "$v" ] || continue
    rm -rf "${bd:?}/$id"
    mkdir -p "$bd/$id" && cp -a "$w/$id/$v" "$bd/$id/" || continue
    echo "$id $v" >> "$mk.new"
    n=$((n + 1))
  done
  for e in $BAKE_REQ; do
    nreq=$((nreq + 1))
    grep -q "^${e#*:} " "$mk.new" && have=$((have + 1))
  done
  chown -R "$usr:$usr" "$bd" 2>/dev/null
  { echo "built $(date -u +%F)"; cat "$mk.new"; } > "$mk"
  rm -f "$mk.new"
  chmod 0644 "$mk"
  say "brave lists baked: $n components, checked ones $have of $nreq${need:+ (missing:$need)}${why:+, $why} ($t s)"
  if [ "$have" -lt "$nreq" ]; then
    tail -n 3 "$log" | cut -c1-150 | while read -r l; do say "brave bake log: $l"; done
  fi
  rm -rf "$w" "$ws" "$log"
}
if [ -x /opt/brave.com/brave/brave ] && command -v python3 > /dev/null && command -v setpriv > /dev/null; then
  install -d -m 0755 /usr/local/share/browsevm
  bake_lists /home/web/.browsevm/warm "$BD" /usr/local/share/browsevm/brave-lists-baked
else
  say "brave lists baked: 0 components (no Brave, python3 or setpriv)"
fi

# guest kernel settings (the kernel arguments are on the bootloader line above). User
# namespaces stay: both browsers' sandboxes need them.
cat > /etc/sysctl.d/90-browsevm.conf <<'SYSCTL'
# browsevm guest kernel (docs/browsevm.md): less for a page that reached the guest
kernel.io_uring_disabled = 2
kernel.unprivileged_bpf_disabled = 1
vm.unprivileged_userfaultfd = 0
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.kexec_load_disabled = 1
kernel.yama.ptrace_scope = 2
kernel.sysrq = 0
dev.tty.ldisc_autoload = 0
SYSCTL
chmod 0644 /etc/sysctl.d/90-browsevm.conf
say "guest sysctl file $(grep -c '^[a-z]' /etc/sysctl.d/90-browsevm.conf) keys"

# kiosk: cage on tty1 as user web, the browser full screen, restarted when closed.
# Unit from cage's wiki "Starting Cage on boot with systemd". pixman = CPU renderer.
# Added: kmsconvt@ next to getty@ (Fedora 45: kmscon is the console of tty1-6 and takes
# the display for itself), NoNewPrivileges (no setuid / file capability gain for
# anything the browser starts: sudo, su, pkexec are dead ends), the browser of this start
# from browsevm-select as an environment file (read by systemd, not by the confined user).
# Crash loop: 5 starts in 5 minutes = the unit fails, browsevm-crashloop (below) powers
# the VM off (the window closes). A page that crashes the browser to retry an unreliable
# exploit gets a few tries, not endless ones. Not in a report run (the domain has a
# serial port): its report must still come out and say why. Never without
# browsevm-sebool (below): the kiosk user may not run files it wrote.
cat > /etc/systemd/system/cage@.service <<'UNIT'
[Unit]
Description=Cage Wayland kiosk on %I
After=systemd-user-sessions.service plymouth-quit-wait.service
Before=graphical.target
ConditionPathExists=/dev/tty0
Wants=dbus.socket systemd-logind.service
After=dbus.socket systemd-logind.service
Conflicts=getty@%i.service kmsconvt@%i.service
After=getty@%i.service kmsconvt@%i.service
Requires=browsevm-sebool.service
After=browsevm-sebool.service
StartLimitIntervalSec=300
StartLimitBurst=5
OnFailure=browsevm-crashloop.service

[Service]
Type=simple
NoNewPrivileges=yes
Environment=WLR_RENDERER=pixman
Environment=XKB_DEFAULT_LAYOUT=us,ara
Environment=XKB_DEFAULT_OPTIONS=grp:alt_shift_toggle
EnvironmentFile=-/run/browsevm-browser.env
ExecStart=/usr/bin/cage -- /usr/local/bin/browsevm-kiosk
ExecStartPost=+sh -c "tty_name='%i'; exec chvt $${tty_name#tty}"
Restart=always
RestartSec=2
User=web
UtmpIdentifier=%I
UtmpMode=user
TTYPath=/dev/%I
TTYReset=yes
TTYVHangup=yes
TTYVTDisallocate=yes
StandardInput=tty-fail
StandardOutput=journal
StandardError=journal
PAMName=cage

[Install]
WantedBy=graphical.target
Alias=display-manager.service
DefaultInstance=tty1
UNIT
# Mullvad Browser's profile: a fixed directory (--profile), new at every start of the VM
# like everything else on its disk. user.js = the browser's own security level Safer
# (JavaScript off on non-HTTPS sites, JIT and some fonts / math off everywhere, audio /
# video click to play). NoScript, shipped with the browser, is what applies the level:
# it stays, its toolbar button stays hidden (the browser's default). Safer is a level the
# browser offers to everybody: users at Safer look like each other. user.js is root's
# (the browser reads it, never writes it).
P=/home/web/.browsevm/profile
install -d -m 0700 -o web -g web /home/web/.browsevm "$P"
cat > "$P/user.js" <<'USERJS'
// browsevm: the browser's own security level Safer
user_pref("browser.security_level.security_slider", 2);
user_pref("browser.security_level.security_custom", false);
USERJS
chmod 0644 "$P/user.js"
say "profile $P, security level $(sed -n 's/.*security_slider", *\([0-9]*\).*/\1/p' "$P/user.js") (2 = Safer)"
# the Mullvad Browser Extension (shipped with the browser) asks for its optional
# permissions (proxy, tabs, all sites) before its proxy feature works, and every VM
# start is a new profile: granted here, before the first start. Firefox keeps granted
# optional permissions in the profile's extension-store; on a new profile it takes them
# over once from extension-preferences.json (the older store's file). Only permissions
# the extension's manifest lists as optional are used.
MBX='{d19a89b9-76c1-4a61-bcd4-49e8de916403}'
printf '{"%s":{"permissions":["proxy","tabs"],"origins":["<all_urls>"]}}\n' "$MBX" > "$P/extension-preferences.json"
chown web:web "$P/extension-preferences.json"
chmod 0600 "$P/extension-preferences.json"
say "browser extensions shipped: $(rpm -ql mullvad-browser 2>/dev/null | grep -o 'distribution/extensions/[^/]*\.xpi$' | sed 's|.*/||' | tr '\n' ' ')"
say "Mullvad extension $MBX permissions preset: proxy tabs <all_urls>"

# what cage runs: the browser in the foreground for as long as it lives (its start
# script may detach). cage ends with its client and the unit starts both again.
# The browser's own default is X11 (the Tor Project keeps Wayland off: one more thing
# that would differ between users), so it runs on cage's Xwayland. Without Xwayland
# (no DISPLAY) it is told to use Wayland: better than no browser.
# First start of every VM start: headless, closed again after its extensions are set
# up. A security level preset before the first start of a new profile was not applied
# until a restart (Tor forum, Tor Browser 12.0; tor-browser#44687 in 16.0a4), and every
# VM start is a new profile: the window only ever shows its second start.
# Brave (when the host chose it: /run/browsevm-browser, from browsevm-select): its own
# throwaway data directory, no first-run pages, software rendering (no GPU in the VM),
# X11 on cage's Xwayland like the other one.
cat > /usr/local/bin/browsevm-kiosk <<'KIOSK'
#!/bin/bash
P=/home/web/.browsevm/profile
S=/home/web/.browsevm/state
me=$(id -u)
B=${BROWSEVM_BROWSER:-$(cat /run/browsevm-browser 2>/dev/null)}
mkdir -p "$S"
id -Z > "$S/context" 2>&1
if [ "$B" = brave ]; then
  plat=x11
  [ -n "${DISPLAY:-}" ] || plat=wayland
  u=$(cat /run/browsevm-start-url 2>/dev/null)
  brave-browser --no-first-run --no-default-browser-check --disable-gpu \
    --ozone-platform="$plat" --user-data-dir=/home/web/.browsevm/brave ${u:+"$u"}
  while pgrep -u "$me" -f 'brave.com/brave/brave' >/dev/null; do sleep 2; done
  exit 0
fi
running() { pgrep -u "$me" -f 'mullvad-?browser' >/dev/null; }
[ -n "${DISPLAY:-}" ] || export MOZ_ENABLE_WAYLAND=1
if [ ! -e "$S/warm" ]; then
  t0=$SECONDS
  mullvad-browser --headless --profile "$P" about:blank >/dev/null 2>&1 &
  for _ in $(seq 40); do [ -s "$P/extensions.json" ] && break; sleep 1; done
  sleep 8
  pkill -TERM -u "$me" -f 'mullvad-?browser'
  for _ in $(seq 20); do running || break; sleep 1; done
  if running; then pkill -KILL -u "$me" -f 'mullvad-?browser'; echo kill > "$S/warm-end"
  else echo term > "$S/warm-end"; fi
  sleep 1
  echo "$((SECONDS - t0))" > "$S/warm"
fi
mullvad-browser --profile "$P"
while running; do sleep 2; done
KIOSK
chmod 0755 /usr/local/bin/browsevm-kiosk
# the kiosk as a confined SELinux user: web is mapped to user_u (user_t: no su / sudo /
# setuid gain, no admin rights, own home + tmp only), and pam_selinux gives cage that
# context the way it does for systemd --user (/etc/pam.d/systemd-user: close, then
# "nottys open"; policy: init_t may transition, also under NoNewPrivileges, to a login
# user domain; default context from init_t = user_r:user_t). Unlike systemd --user, cage
# holds the tty systemd opened for it: pam_selinux relabels it for the user
# (user_tty_device_t, back at session close), the way login does. With nottys user_t was
# refused tty_device_t and cage exited at once (trial 2026-11-17). Its output goes to the
# journal (with a tty as input it would go to the tty).
cat > /etc/pam.d/cage <<'PAM'
auth           required        pam_unix.so nullok
account        required        pam_unix.so
session        required        pam_selinux.so close
session        required        pam_unix.so
session        required        pam_selinux.so open
session        required        pam_systemd.so
PAM
# user_t may not run files from its home or /tmp (user_exec_content off: SELinux W^X for
# what the browser writes, e.g. a stage-2 payload). Set at every boot before cage (the
# boolean is runtime state; the policy store in the image is not touched).
cat > /etc/systemd/system/browsevm-sebool.service <<'UNIT'
[Unit]
Description=browsevm: the kiosk user may not run files from its home or /tmp (SELinux)
Before=cage@tty1.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/setsebool user_exec_content off

[Install]
WantedBy=graphical.target
UNIT
systemctl enable browsevm-sebool.service >/dev/null 2>&1
# user_exec_content off takes "map" too: Fedora's exec permission set carries it, and the
# boolean is the only rule that gives user_t map on its home and /tmp files. Without it
# (first try) Mullvad Browser's database shared memory and the accessibility bus's
# settings were denied (map), and Brave did not start. A small module gives
# map back - never execute: execve and executable mappings of those files still need
# "execute", which stays denied. -n: built into the image's policy, loaded at its boot.
cat > /root/browsevm_map.cil <<'CIL'
; browsevm kiosk: read / write mappings of its own home and /tmp files (not execute)
(allow user_t user_home_type (file (map)))
(allow user_t user_tmp_t (file (map)))
CIL
if semodule -n -i /root/browsevm_map.cil > /tmp/semodule.log 2>&1; then
  say "selinux module browsevm_map $(semodule -l 2>/dev/null | grep -qx browsevm_map && echo installed || echo MISSING)"
else
  say "selinux module browsevm_map FAILED: $(head -c 200 /tmp/semodule.log | tr '\n' ' ')"
fi
rm -f /root/browsevm_map.cil

# the kiosk unit failed for good (crash loop): power off, except in a report run (the
# domain has a serial port: a real UART reports a type other than 0)
cat > /usr/local/sbin/browsevm-crashloop <<'CRASH'
#!/bin/bash
t=$(cat "${BROWSEVM_TTY_TYPE:-/sys/class/tty/ttyS0/type}" 2>/dev/null)
if [ -n "$t" ] && [ "$t" != 0 ]; then
  echo "kiosk crash loop: report run, no poweroff"
  exit 0
fi
echo "kiosk crash loop: powering off"
exec systemctl poweroff --no-block
CRASH
chmod 0755 /usr/local/sbin/browsevm-crashloop
cat > /etc/systemd/system/browsevm-crashloop.service <<'UNIT'
[Unit]
Description=browsevm: the kiosk failed again and again - power the VM off

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/browsevm-crashloop
UNIT
usermod -Z user_u web 2>/tmp/seuser.log || semanage login -a -s user_u web 2>>/tmp/seuser.log || true
su=$(awk -F: '$1 == "web" { print $2 }' /etc/selinux/targeted/seusers 2>/dev/null)
if [ "$su" = user_u ]; then say "seuser web user_u"
else say "MISSING seuser web (now: ${su:-default}) $(head -c 160 /tmp/seuser.log | tr '\n' ' ')"; fi
rm -f /tmp/seuser.log
say "pam cage selinux lines $(grep -c pam_selinux /etc/pam.d/cage)"
systemctl enable cage@tty1.service
systemctl set-default graphical.target

# no text console on any VT: nobody can log in anyway (both accounts locked), and on
# Fedora 45 the console (kmscon) holds the display exclusively, so it showed its login
# prompt instead of the kiosk. Package removed if nothing needs it, units masked either
# way, logind starts no console when a VT is switched to. No login prompt on the serial
# port either (console=ttyS0 from the install made systemd start serial-getty there).
kc=$(rpm -qa 'kmscon*')
if [ -n "$kc" ] && rpm -e $kc >/dev/null 2>&1; then
  say "kmscon removed"
else
  say "kmscon $([ -n "$kc" ] && echo "kept (needed by another package), masked" || echo "not installed")"
fi
systemctl mask kmsconvt@.service getty@.service serial-getty@.service >/dev/null 2>&1
mkdir -p /etc/systemd/logind.conf.d
printf '[Login]\nNAutoVTs=0\nReserveVT=0\n' > /etc/systemd/logind.conf.d/browsevm.conf

# the kiosk's own state for the host admin. Nobody can log in to look, so a small unit
# writes it to the first serial port. The browsing domain has no serial port (the open
# fails, nothing is sent); "browsevm.sh report" starts the VM once with one.
cat > /usr/local/sbin/browsevm-report <<'REPORT'
#!/bin/bash
( : > /dev/ttyS0 ) 2>/dev/null || exit 0
P=/home/web/.browsevm/profile
S=/home/web/.browsevm/state
BP='mullvad-?browser|brave.com/brave/brave'
# --- report functions (the tests run them on made-up directories)
# list_version <dir>: the installed version of a Brave component. Chromium's component
# installer makes the component's directory when the component is registered; the
# version directory (with its manifest.json) is moved in when the download is
# installed, so only that counts
list_version() {
  local m
  for m in "$1"/*/manifest.json; do
    [ -e "$m" ] && basename "$(dirname "$m")"
  done | sort -V | tail -n 1
}
# renderer_line <pid> [<proc dir>]: one RENDERER line. A child of Chromium's zygote has
# its whole command line as one string, the switches joined by spaces
# (base::SetProcessTitleFromCommandLine), so --js-flags is looked for in the joined
# text. exec-anon = executable memory without a file behind it (JIT code): none with
# --jitless, V8 then allocates no executable memory at all; ? = maps not readable
renderer_line() {
  local d=${2:-/proc/$1} cl jf j sc dep nn m xa
  cl=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
  cl=${cl% }
  jf=$(printf '%s\n' "$cl" | grep -o -e '--js-flags=[^ ]*' | head -n 1)
  jf=${jf#--js-flags=}
  case ",$jf," in *,--jitless,*) j=yes ;; *) j=no ;; esac
  sc=$(sed -n 's/^Seccomp:[[:space:]]*//p' "$d/status" 2>/dev/null)
  dep=$(awk '/^NSpid:/ { print NF - 2 }' "$d/status" 2>/dev/null)
  nn=$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' "$d/status" 2>/dev/null)
  m=$(cat "$d/maps" 2>/dev/null)
  if [ -n "$m" ]; then
    xa=$(printf '%s\n' "$m" |
      awk '$2 ~ /x/ && (NF < 6 || $6 ~ /^(\[anon:|\/memfd:|\/dev\/zero)/) { n++ } END { print n + 0 }')
  else
    xa='?'
  fi
  echo "RENDERER pid $1 jitless $j seccomp ${sc:-?} pidns-depth ${dep:-?} nnp ${nn:-?} exec-anon $xa cmdline ${#cl} js-flags ${jf:-none}"
}
# --- end of report functions
# Mullvad Browser's first start is headless (up to about a minute): wait for the window.
# The choice is read again every round (written by browsevm-select before cage starts).
for _ in $(seq 30); do
  B=$(cat /run/browsevm-browser 2>/dev/null)
  if pgrep -u web -f "$BP" >/dev/null && { [ "$B" = brave ] || [ -e "$S/warm" ]; }; then break; fi
  sleep 5
done
sleep 20
B=$(cat /run/browsevm-browser 2>/dev/null)
# Brave's filter list components: <id> = the component's directory in the data directory
# (name of the list in the report : its catalog UUID or - : component id). Brave starts
# its ad-block service at the first web page (brave-core: ad_block_service() is made on
# first use), then fetches the list catalog, then the lists, one download after the
# other: a report run with probes opens one page (browsevm-select), so then wait up to
# 240 s for an installed version of each, and note when each came (seconds after
# Brave's start, at most 5 s late). Without a page there is nothing to wait for. The
# image has the lists baked in (MK: "<component id> <version>" per list, from the build):
# then each one is there at the first check
MK=/usr/local/share/browsevm/brave-lists-baked
AB="catalog:-:gkboaolpopklhgplhaaiboijnklogmbc
resources:-:mfddibmblmbccpadfndgakiopmmhebop
default:-:iodkpdagapdfkphljnddpjlldadblomo
annoyances:67E792D4-AE03-4D1A-9EDE-80E01C81F9B8:omoaeaghhgmiojkeaemjkpkmelmalbgo
tracking-urls:E2FA7D98-0BD5-493E-8AF4-950604ADE9CB:acjngemejiflkehbcbomjgkbfhjlgioh
arabic:9FCEECEC-52B4-4487-8E57-8781E82C91D0:mpgdjfnjjmglioiflfioiappfbdbkeno
social:7911A1CB-304E-4CDB-ABB3-E2A94A37E4DD:nbkknaieglghmocpollinelcggiehfco
newsletter:690FF3B4-8B6B-4709-8505-FEC6643D7BD9:kdddfellohomdnfkdhombbddhojklibj"
BD=/home/web/.browsevm/brave
declare -A AT
if [ "$B" = brave ] && [ -s /run/browsevm-start-url ]; then
  p=$(pgrep -u web -o -f 'brave.com/brave/brave')
  et=$(ps -o etimes= -p "${p:-0}" 2>/dev/null | tr -d ' ')
  t0=$(( $(date +%s) - ${et:-0} ))
  for _ in $(seq 48); do
    now=$(( $(date +%s) - t0 ))
    [ -n "$T1" ] || T1=$now
    miss=0
    for e in $AB; do
      n=${e%%:*}
      [ -n "${AT[$n]}" ] && continue
      if [ -n "$(list_version "$BD/${e##*:}")" ]; then AT[$n]=$now; else miss=1; fi
    done
    [ "$miss" = 0 ] && break
    sleep 5
  done
fi
{
  echo "BROWSEVM-REPORT begin"
  echo "BROWSER ${B:-none} (chosen by the host)"
  echo "-- cage unit"
  systemctl show cage@tty1.service -p ActiveState -p SubState -p NRestarts -p ExecMainStatus | tr '\n' ' '
  echo
  echo "CAGE-LIMIT $(systemctl show cage@tty1.service -p StartLimitBurst -p StartLimitIntervalUSec -p OnFailure | tr '\n' ' ')"
  journalctl -b -u cage@tty1.service --no-pager -o cat -n 40 | cut -c1-200
  echo "-- processes of web: name, SELinux label, no_new_privs"
  for p in $(pgrep -u web -x cage) $(pgrep -u web -o -f "$BP"); do
    printf '%s  %s  nnp=%s\n' "$(cat /proc/$p/comm)" "$(tr -d '\0' < /proc/$p/attr/current)" \
      "$(sed -n 's/^NoNewPrivs:[[:space:]]*//p' /proc/$p/status)"
  done
  echo "browser processes: $(pgrep -u web -c -f "$BP")"
  p=$(pgrep -u web -n -f "$BP")
  [ -n "$p" ] && echo "display: $(tr '\0' '\n' < /proc/$p/environ | grep -E '^(DISPLAY|WAYLAND_DISPLAY|MOZ_ENABLE_WAYLAND)=' | tr '\n' ' ')"
  pgrep -a Xwayland | cut -c1-100
  echo "-- sessions"
  loginctl list-sessions --no-legend --no-pager
  echo "-- consoles"
  systemctl list-units --all --no-legend --no-pager 'getty*' 'serial-getty*' 'kmscon*' 'autovt*' | cut -c1-110
  rpm -q kmscon
  echo "-- SELinux"
  getenforce
  echo "seuser web: $(awk -F: '$1 == "web" { print $2 }' /etc/selinux/targeted/seusers)"
  echo "kiosk id -Z: $(cat "$S/context" 2>/dev/null || echo none)"
  getsebool user_exec_content deny_execmem 2>/dev/null | tr '\n' ' '
  echo
  echo "SEBOOL $(getsebool user_exec_content 2>/dev/null | tr -s ' ') (unit browsevm-sebool $(systemctl is-active browsevm-sebool.service))"
  echo "SEMODULE browsevm_map $(semodule -l 2>/dev/null | grep -qx browsevm_map && echo present || echo missing)"
  echo "processes of web (label, pid, name):"
  ps -u web -o label=,pid=,comm= | sort -k3 | cut -c1-110
  for x in Xwayland cage; do
    p=$(pgrep -o -x "$x")
    [ -n "$p" ] && echo "$x: $(tr -d '\0' < /proc/$p/attr/current)  exe $(ls -Z "$(readlink /proc/$p/exe)" 2>/dev/null | cut -c1-110)"
  done
  p=$(pgrep -u web -o -f "$BP")
  [ -n "$p" ] && echo "browser exe: $(ls -Z "$(readlink /proc/$p/exe)" 2>/dev/null | cut -c1-120)"
  echo "tty1: $(ls -Z /dev/tty1 | cut -c1-80)"
  echo "AVC denials this boot: $(journalctl -b --no-pager -o cat -g 'avc: +denied' | wc -l)"
  journalctl -b --no-pager -o cat -g 'avc: +denied' |
    sed -n 's/.*{ \([^}]*\) } for .*comm="\([^"]*\)".*scontext=[^:]*:[^:]*:\([^:]*\):[^ ]* tcontext=[^:]*:[^:]*:\([^:]*\):[^ ]* tclass=\([a-z_0-9]*\).*/\2 \3 -> \4 \5 {\1}/p' |
    sort | uniq -c | sort -rn | head -n 25 | cut -c1-160
  journalctl -b --no-pager -o cat -g 'avc: +denied' -n 6 | cut -c1-220
  # what the browser said (its output goes to the kiosk unit's journal): why it ended,
  # when it did
  echo "-- kiosk log (cage + browser), last 25 lines"
  journalctl -b -u cage@tty1.service --no-pager -o cat -n 25 | cut -c1-200
  if [ "$B" = brave ]; then
  echo "-- Brave"
  p=$(pgrep -u web -o -f 'brave.com/brave/brave')
  [ -n "$p" ] && echo "browser command: $(tr '\0' ' ' < /proc/$p/cmdline | cut -c1-200)"
  f=/etc/brave/policies/managed/browsevm.json
  echo "policies: $(grep -c '^  "' "$f" 2>/dev/null) keys in $f"
  grep -E '"(DefaultJavaScriptJitSetting|DefaultJavaScriptOptimizerSetting|BraveWebDiscoveryEnabled|BraveP3AEnabled|BraveStatsPingEnabled|MetricsReportingEnabled|WebRtcIPHandling|DownloadRestrictions|RestoreOnStartup)"' "$f" | tr -d ' ,'
  ls "$BD" 2>/dev/null | head -n 12 | tr '\n' ' '
  echo
  [ -d "$BD/Default" ] && echo "BRAVE-PROFILE present" || echo "BRAVE-PROFILE missing"
  echo "-- Brave filter lists: Local State (brave.ad_block.regional_filters) + list components"
  echo "start page: $(cat /run/browsevm-start-url 2>/dev/null || echo none); data directory: $(ls -A "$BD" 2>/dev/null | wc -l) entries"
  ls_f="$BD/Local State"
  nb=$(grep -c '^[a-p]' "$MK" 2>/dev/null)
  echo "ADBLOCK-BAKED ${nb:-0} lists in the image, built $(sed -n 's/^built //p' "$MK" 2>/dev/null | head -n 1)"
  echo "ADBLOCK-FIRST-CHECK ${T1:--} s after Brave's start"
  for e in $AB; do
    n=${e%%:*}; r=${e#*:}; u=${r%%:*}; c=${r#*:}
    if [ "$u" = - ]; then
      st=always
    else
      st=$(grep -o "\"$u\": *{\"enabled\": *[a-z]*}" "$ls_f" 2>/dev/null | grep -o 'true\|false' | head -n 1)
    fi
    v=$(list_version "$BD/$c")
    bv=$(awk -v i="$c" '$1 == i { print $2 }' "$MK" 2>/dev/null)
    echo "ADBLOCK $n enabled ${st:-missing} component ${v:-none} after ${AT[$n]:--} s baked ${bv:--}"
  done
  # the main exploit mitigations of every renderer (the processes that run the pages):
  # V8 JIT off (--jitless in --js-flags, from DefaultJavaScriptJitSetting 2; then no
  # executable memory of its own), seccomp-bpf filter (Seccomp 2), own pid namespace
  # (NSpid depth >= 1), no_new_privs. Chromium keeps JIT for brave:// /
  # chrome-untrusted:// pages (IsJitDisabledForSite: web schemes only) and starts a
  # spare renderer before it knows the site (no flags): a web site's renderer has it
  echo "-- Brave renderers"
  nr=0; nj=0; nsc=0; npn=0; njx=0
  for p in $(pgrep -u web -f -- '--type=renderer'); do
    [ -r "/proc/$p/status" ] || continue
    l=$(renderer_line "$p")
    read -r _ _ _ _ j _ sc _ d _ _ _ xa _ <<< "$l"
    nr=$((nr + 1))
    [ "$j" = yes ] && nj=$((nj + 1))
    [ "$j" = yes ] && [ "$xa" = 0 ] && njx=$((njx + 1))
    [ "$sc" = 2 ] && nsc=$((nsc + 1))
    [ "${d:-0}" -ge 1 ] 2>/dev/null && npn=$((npn + 1))
    echo "$l" | cut -c1-200
  done
  echo "RENDERERS $nr jitless $nj seccomp2 $nsc own-pidns $npn jitless-without-exec $njx"
  else
  echo "-- security level (kiosk profile $P)"
  echo "first start (headless): $(cat "$S/warm" 2>/dev/null || echo none) s, ended by $(cat "$S/warm-end" 2>/dev/null || echo -)"
  p=$(pgrep -u web -o -f 'mullvad-?browser')
  [ -n "$p" ] && echo "browser command: $(tr '\0' ' ' < /proc/$p/cmdline | cut -c1-160)"
  if [ -f "$P/prefs.js" ]; then
    grep -E 'security_level|hideNoScript' "$P/prefs.js" | cut -c1-120
  else
    echo "no prefs.js in the profile"
  fi
  echo "-- Mullvad extension permissions (preset)"
  echo "extension-preferences.json: $([ -e "$P/extension-preferences.json" ] && echo "still there" || echo "taken over (gone)")"
  fi
  echo "-- guest kernel (sysctl file, kernel command line)"
  for k in kernel.io_uring_disabled kernel.unprivileged_bpf_disabled vm.unprivileged_userfaultfd \
           kernel.kptr_restrict kernel.dmesg_restrict kernel.kexec_load_disabled kernel.yama.ptrace_scope \
           kernel.sysrq dev.tty.ldisc_autoload; do
    echo "SYSCTL $k $(sysctl -n "$k" 2>/dev/null || echo missing)"
  done
  echo "CMDLINE $(cat /proc/cmdline)" | cut -c1-400
  echo "-- network"
  ip -br addr | cut -c1-110
  if [ -d /proc/sys/net/ipv6 ]; then echo "IPV6 on: $(ip -6 -br addr | tr '\n' ' ')"; else echo "IPV6 off"; fi
  echo "FIREWALLD $(systemctl is-active firewalld) zone $(firewall-cmd --get-default-zone 2>/dev/null || echo none)"
  echo "-- sound cards"
  cat /proc/asound/cards
  echo "-- errors of this boot"
  journalctl -b -p err --no-pager -o cat -n 12 | cut -c1-200
  echo "-- versions"
  rpm -q mullvad-browser brave-browser cage xorg-x11-server-Xwayland kernel-core | tr '\n' ' '
  echo
  # probes, only when the host asked for them (browsevm.sh report with
  # BROWSEVM_REPORT_PROBE: an SMBIOS OEM string "browsevm-probe <ip>:<port> ..."):
  # TCP to each target once (must not open: host, other bridges, LAN), then rounds of
  # internet checks with the time, for a Mullvad disconnect done by the host meanwhile
  pr=$(tr -c '[:print:]' '\n' < /sys/firmware/dmi/entries/11-0/raw 2>/dev/null |
       grep -o 'browsevm-probe[0-9.: ]*' | head -n 1)
  if [ -n "$pr" ]; then
    echo "-- probes (asked for by the host)"
    for t in ${pr#browsevm-probe}; do
      ip=${t%:*}; port=${t##*:}
      t0=$(date +%s%N)
      timeout 4 bash -c "exec 3<>/dev/tcp/$ip/$port" 2>/dev/null
      rc=$?
      case $rc in 0) r=OPEN ;; 124) r=timeout ;; *) r=closed ;; esac
      echo "PROBE lateral $t $r $(( ($(date +%s%N) - t0) / 1000000 )) ms"
    done
    mip=$(getent ahostsv4 am.i.mullvad.net | awk 'NR == 1 { print $1 }')
    echo "PROBE internet address of am.i.mullvad.net: ${mip:-none}"
    # DNS rebinding: a public name whose answer is a private address (the one its name
    # spells) must get no address (the bridge's dnsmasq: stop-dns-rebind)
    rb=$(getent ahostsv4 10-0-0-1.sslip.io | awk 'NR == 1 { print $1 }')
    echo "PROBE rebind 10-0-0-1.sslip.io: ${rb:-none}"
    for n in $(seq "${BROWSEVM_PROBE_ROUNDS:-30}"); do
      st=$(date +%s)
      a=fail
      curl -fsS --max-time 4 https://am.i.mullvad.net/connected 2>/dev/null | grep 'You are connected' >/dev/null && a=ok
      b=fail
      [ -n "$mip" ] && timeout 3 bash -c "exec 3<>/dev/tcp/$mip/443" 2>/dev/null && b=ok
      echo "PROBE round $n start $st mullvad-check $a tcp-443 $b"
      sleep 2
    done
    echo "PROBE done"
  fi
  echo "BROWSEVM-REPORT end"
} > /dev/ttyS0 2>&1
REPORT
chmod 0755 /usr/local/sbin/browsevm-report
cat > /etc/systemd/system/browsevm-report.service <<'UNIT'
[Unit]
Description=browsevm: kiosk state to the serial port (only a domain that has one)
# the browser of this start is known only after browsevm-select (multi-user.target comes
# before graphical.target: without this the report read an empty choice)
After=browsevm-select.service

[Service]
Type=simple
ExecStart=/usr/local/sbin/browsevm-report

[Install]
WantedBy=multi-user.target
UNIT
systemctl enable browsevm-report.service >/dev/null 2>&1

# which browser this start: the host puts "browsevm-browser mullvad|brave" into an SMBIOS
# OEM string of the domain (browsevm-ctl, at every start). Read by root before cage
# starts (the DMI table is root's), written to /run/browsevm-browser for the kiosk.
# Anything else, or nothing: Mullvad Browser.
cat > /usr/local/sbin/browsevm-select <<'SELECT'
#!/bin/bash
dmi=${BROWSEVM_DMI:-/sys/firmware/dmi/entries/11-0/raw}
run=${BROWSEVM_RUN:-/run}
oem=$(tr -c '[:print:]' '\n' < "$dmi" 2>/dev/null)
b=$(printf '%s\n' "$oem" | grep -o 'browsevm-browser [a-z]*' | head -n 1)
b=${b#browsevm-browser }
case $b in brave) ;; *) b=mullvad ;; esac
echo "$b" > "$run/browsevm-browser"
echo "BROWSEVM_BROWSER=$b" > "$run/browsevm-browser.env"
# a report run with probes: Brave opens one web page (Mullvad's own check page, as the
# probes): starts Brave's ad-block service and gives the report a renderer of a web site
rm -f "$run/browsevm-start-url"
if printf '%s\n' "$oem" | grep -q 'browsevm-probe'; then
  echo "https://am.i.mullvad.net/" > "$run/browsevm-start-url"
  chmod 0644 "$run/browsevm-start-url"
fi
chmod 0644 "$run/browsevm-browser" "$run/browsevm-browser.env"
SELECT
chmod 0755 /usr/local/sbin/browsevm-select
cat > /etc/systemd/system/browsevm-select.service <<'UNIT'
[Unit]
Description=browsevm: browser of this start (SMBIOS OEM string from the host)
Before=cage@tty1.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/browsevm-select

[Install]
WantedBy=graphical.target
UNIT
systemctl enable browsevm-select.service >/dev/null 2>&1
restorecon -RF /usr/local/sbin /usr/local/bin /usr/local/share/browsevm /etc/systemd/system \
  /etc/pam.d/cage /etc/brave /home/web 2>/dev/null

# the base is updated by the host admin only; every start is a throwaway overlay
systemctl disable dnf-makecache.timer 2>/dev/null
firewall-offline-cmd --set-default-zone=drop >/dev/null
# nothing in the VM is kept anyway
mkdir -p /etc/systemd/journald.conf.d
printf '[Journal]\nStorage=volatile\n' > /etc/systemd/journald.conf.d/browsevm.conf

for p in cage mullvad-browser brave-browser xorg-x11-server-Xwayland gtk3 pipewire wireplumber mesa-dri-drivers \
         firefox openssh-server qemu-guest-agent spice-vdagent; do
  if rpm -q "$p" >/dev/null 2>&1; then say "pkg $p yes"; else say "pkg $p no"; fi
done
say "selinux $(sed -n 's/^SELINUX=//p' /etc/selinux/config)"
say "firewall default zone $(firewall-offline-cmd --get-default-zone)"
say "default target $(systemctl get-default)"
say "cage unit $(systemctl is-enabled cage@tty1.service)"
say "consoles kmsconvt@ $(systemctl is-enabled kmsconvt@tty1.service 2>&1 | tail -n 1), getty@ $(systemctl is-enabled getty@tty1.service 2>&1 | tail -n 1), serial-getty@ $(systemctl is-enabled serial-getty@ttyS0.service 2>&1 | tail -n 1)"
say "report unit $(systemctl is-enabled browsevm-report.service 2>&1 | tail -n 1), browser select unit $(systemctl is-enabled browsevm-select.service 2>&1 | tail -n 1)"
say "kiosk script $(test -x /usr/local/bin/browsevm-kiosk && echo present || echo MISSING)"
say "sebool unit $(systemctl is-enabled browsevm-sebool.service 2>&1 | tail -n 1), cage start limit $(sed -n 's/^\(StartLimitBurst\|OnFailure\)=//p' /etc/systemd/system/cage@.service | tr '\n' ' ')"
say "kernel args $(sed -n 's/^options //p' /boot/loader/entries/*.conf 2>/dev/null | head -n 1 | tr ' ' '\n' | grep -E '^(slab_nomerge|init_on_alloc|init_on_free|page_alloc|randomize_kstack|debugfs|ipv6|systemd\.tty)' | tr '\n' ' ')"
say "release $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release)"
say "post done"
%end

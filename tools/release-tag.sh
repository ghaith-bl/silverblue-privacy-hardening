#!/usr/bin/env bash
# tools/release-tag.sh - signed release tags (SSH key, git gpg.format=ssh).
#
# The key is made and kept by the admin account (text console, never the GNOME session:
# a program in the daily session cannot read it or watch its passphrase being typed).
# The admin signs the tag in its own clone; the daily user only carries the signed tag
# to GitHub and cannot change it unseen (the signature covers the tag and the commit).
#
#   admin:  tools/release-tag.sh key          make the key (once; passphrase asked twice)
#           tools/release-tag.sh selftest     sign + verify a throwaway tag (passphrase)
#           tools/release-tag.sh sign <clone> <vX.Y.Z> <tree>
#                     annotated signed tag on HEAD of <clone>; HEAD must be origin/main,
#                     clean, with this tree; tag file (git bundle) -> /tmp/from-admin
#   daily:  tools/release-tag.sh push <clone> <vX.Y.Z> <bundle>
#                     the tag from the bundle, checked with the clone's
#                     docs/allowed_signers (committed), on HEAD = origin/main; pushed
#                     after y
#
# Key: ~/.ssh/release-signing (ed25519, 100 KDF rounds, passphrase required). Its public
# half goes into docs/allowed_signers of both repositories and on GitHub as a Signing key
# (Settings, SSH and GPG keys, New SSH key, key type Signing Key). Tagger = the HEAD
# commit's author (a GitHub noreply address): GitHub shows the tag as Verified.
# Anyone can check a tag: README, Verify a release.
#
# refs: git-config gpg.format / gpg.ssh.allowedSignersFile, ssh-keygen(1) -Y sign /
# verify, OpenSSF Scorecard Signed-Releases, SLSA source integrity.
set -euo pipefail
umask 077

KEY=${RELEASE_KEY:-$HOME/.ssh/release-signing}
OUTBOX=${RELEASE_OUTBOX:-/tmp/from-admin}
TAG_RE='^v[0-9]+\.[0-9]+\.[0-9]+$'
NOREPLY_RE='^[0-9]+\+[A-Za-z0-9-]+@users\.noreply\.github\.com$'
TMP=""
trap '[[ -n $TMP ]] && rm -rf "$TMP"' EXIT

say() { printf '%s\n' "$*"; }
die() { printf 'STOP: %s\n' "$*" >&2; exit 1; }
yes_answer() { [[ $1 == y || $1 == Y || $1 == $'\xd8\xba' ]]; }   # + the y key on the Arabic layout

need() { command -v "$1" >/dev/null || die "$1 missing"; }

# the key exists, is ours, 0600, and has a passphrase (ssh-keygen -y with an empty one fails)
key_ok() {
  [[ -f $KEY && ! -L $KEY && -f $KEY.pub && ! -L $KEY.pub ]] ||
    die "no key $KEY: tools/release-tag.sh key"
  [[ $(stat -c '%u %a' "$KEY") == "$(id -u) 600" ]] || die "$KEY: not mine or not 0600"
  if ssh-keygen -y -P '' -f "$KEY" >/dev/null 2>&1; then
    die "$KEY has no passphrase: remove both files, make it again"
  fi
}

# allowed_signers line for git: <mail> namespaces="git" <type> <key> (no comment)
allowed_line() {   # $1 = mail
  local t k _c
  read -r t k _c < "$KEY.pub"
  printf '%s namespaces="git" %s %s\n' "$1" "$t" "$k"
}

repo_name() {   # $1 = clone: the origin's last path part, without .git
  local u
  u=$(git -C "$1" remote get-url origin)
  u=${u%.git}
  printf '%s\n' "${u##*/}"
}

# clean, on main, HEAD = origin/main after a fetch; tag new here and on origin
clone_ready() {   # $1 = clone, $2 = tag
  local c=$1 t=$2
  [[ -d $c/.git ]] || die "no git clone: $c"
  [[ -z $(git -C "$c" status --porcelain) ]] || die "$c: worktree not clean"
  [[ $(git -C "$c" rev-parse --abbrev-ref HEAD) == main ]] || die "$c: not on main"
  git -C "$c" fetch -q origin main || die "$c: git fetch failed (tunnel up?)"
  [[ $(git -C "$c" rev-parse HEAD) == "$(git -C "$c" rev-parse origin/main)" ]] ||
    die "$c: HEAD is not origin/main (pull or push first)"
  if git -C "$c" rev-parse -q --verify "refs/tags/$t" >/dev/null; then die "$c: tag $t exists here"; fi
  if git -C "$c" ls-remote --exit-code --tags origin "refs/tags/$t" >/dev/null 2>&1; then
    die "$c: tag $t exists on GitHub"
  fi
}

cmd_key() {
  [[ $EUID -ne 0 ]] || die "as the admin, not root"
  need ssh-keygen
  [[ ! -e $KEY && ! -e $KEY.pub && ! -L $KEY && ! -L $KEY.pub ]] ||
    die "$KEY exists (its fingerprint: ssh-keygen -lf $KEY.pub)"
  # the admin's home top is immutable (harden-workstation.sh accounts: admin home lock):
  # a missing ~/.ssh needs root once (admin script 117 makes it)
  install -d -m 0700 "${KEY%/*}" 2>/dev/null ||
    die "cannot make ${KEY%/*} (home locked? sudo chattr -i ~; mkdir -m 0700 ${KEY%/*}; sudo chattr +i ~)"
  [[ $(stat -c '%u %a' "${KEY%/*}") == "$(id -u) 700" ]] || die "${KEY%/*}: not mine or not 0700"
  say "new release signing key $KEY: choose a passphrase (asked twice), keep it safe"
  ssh-keygen -q -t ed25519 -a 100 -C release-signing -f "$KEY"
  chmod 0600 "$KEY"
  chmod 0644 "$KEY.pub"
  if ssh-keygen -y -P '' -f "$KEY" >/dev/null 2>&1; then
    rm -f "$KEY" "$KEY.pub"
    die "empty passphrase: key removed, run again with one"
  fi
  say "public key (for docs/allowed_signers and GitHub, key type Signing Key):"
  cat "$KEY.pub"
  say "fingerprint: $(ssh-keygen -lf "$KEY.pub")"
}

cmd_selftest() {
  need ssh-keygen
  key_ok
  TMP=$(mktemp -d)
  git init -q "$TMP/r"
  git -C "$TMP/r" -c user.name=selftest -c user.email=selftest@localhost \
    -c commit.gpgsign=false commit -q --allow-empty -m selftest
  allowed_line selftest@localhost > "$TMP/allowed"
  say "signing a throwaway tag (passphrase):"
  git -C "$TMP/r" -c gpg.format=ssh -c user.signingkey="$KEY" -c user.name=selftest \
    -c user.email=selftest@localhost tag -s -m selftest v0.0.0 || die "signing failed"
  git -C "$TMP/r" -c gpg.ssh.allowedSignersFile="$TMP/allowed" verify-tag v0.0.0 2>&1 |
    LC_ALL=C cat -v
  git -C "$TMP/r" -c gpg.ssh.allowedSignersFile="$TMP/allowed" verify-tag v0.0.0 \
    >/dev/null 2>&1 || die "the signature did not verify"
  say "selftest ok: sign + verify work with $KEY"
}

cmd_sign() {   # $1 = clone, $2 = tag, $3 = tree
  [[ $# -eq 3 ]] || die "usage: $0 sign <clone> <vX.Y.Z> <tree>"
  local c t=$2 tree=$3 name mail repo out
  [[ $EUID -ne 0 ]] || die "as the admin, not root"
  [[ $t =~ $TAG_RE ]] || die "tag name must be vX.Y.Z: $t"
  [[ $tree =~ ^[0-9a-f]{40}$ ]] || die "tree: 40 hex characters"
  need ssh-keygen
  key_ok
  c=$(cd "$1" && pwd -P) || die "no such directory: $1"
  clone_ready "$c" "$t"
  [[ $(git -C "$c" rev-parse 'HEAD^{tree}') == "$tree" ]] ||
    die "$c: HEAD tree $(git -C "$c" rev-parse 'HEAD^{tree}'), wanted $tree"
  name=$(git -C "$c" log -1 --format=%an)
  mail=$(git -C "$c" log -1 --format=%ae)
  [[ $mail =~ $NOREPLY_RE ]] || die "HEAD's author mail is not a GitHub noreply address"
  repo=$(repo_name "$c")
  [[ $repo =~ ^[A-Za-z0-9._-]+$ ]] || die "odd repository name: $repo"
  say "$repo: $(git -C "$c" log -1 --format='%h %s' | cut -c1-90)"
  say "signing tag $t (passphrase):"
  git -C "$c" -c gpg.format=ssh -c user.signingkey="$KEY" -c user.name="$name" \
    -c user.email="$mail" tag -s -m "$repo $t" "$t" HEAD || die "signing failed"
  TMP=$(mktemp -d)
  allowed_line "$mail" > "$TMP/allowed"
  if ! git -C "$c" -c gpg.ssh.allowedSignersFile="$TMP/allowed" verify-tag "$t" >/dev/null 2>&1; then
    git -C "$c" tag -d "$t" >/dev/null
    die "the new tag did not verify: removed"
  fi
  if [[ -L $OUTBOX ]] || { [[ -e $OUTBOX ]] && [[ $(stat -c %u "$OUTBOX") != "$(id -u)" ]]; }; then
    die "$OUTBOX is not mine: tag kept here, no file written"
  fi
  install -d -m 0755 "$OUTBOX"
  out=$OUTBOX/$repo-$t.bundle
  rm -f "$out"
  # the tag object only: the commit is on GitHub already (HEAD = origin/main)
  git -C "$c" bundle create "$TMP/tag.bundle" "refs/tags/$t" ^HEAD >/dev/null 2>&1 ||
    die "git bundle failed"
  install -m 0644 "$TMP/tag.bundle" "$out"
  say "signed: $t -> $(git -C "$c" rev-parse --short HEAD), tagger $name"
  say "tag file for the daily user: $out"
  say "daily user: tools/release-tag.sh push <its clone of $repo> $t $out"
}

cmd_push() {   # $1 = clone, $2 = tag, $3 = bundle
  [[ $# -eq 3 ]] || die "usage: $0 push <clone> <vX.Y.Z> <bundle>"
  local c t=$2 b=$3 allowed ans mail
  [[ $EUID -ne 0 ]] || die "as the daily user, not root"
  [[ $t =~ $TAG_RE ]] || die "tag name must be vX.Y.Z: $t"
  [[ -f $b && ! -L $b ]] || die "no tag file: $b"
  c=$(cd "$1" && pwd -P) || die "no such directory: $1"
  clone_ready "$c" "$t"
  allowed=$c/docs/allowed_signers
  git -C "$c" ls-files --error-unmatch docs/allowed_signers >/dev/null 2>&1 ||
    die "$c: docs/allowed_signers is not committed"
  git -C "$c" fetch -q "$b" "refs/tags/$t:refs/tags/$t" || die "no tag $t in $b"
  drop() { git -C "$c" tag -d "$t" >/dev/null 2>&1 || true; die "$*"; }
  [[ $(git -C "$c" cat-file -t "refs/tags/$t") == tag ]] || drop "$t is not an annotated tag: removed"
  [[ $(git -C "$c" rev-parse "refs/tags/$t^{commit}") == "$(git -C "$c" rev-parse HEAD)" ]] ||
    drop "$t does not point to HEAD (origin/main): removed"
  mail=$(git -C "$c" for-each-ref --format='%(taggeremail:trim)' "refs/tags/$t")
  [[ $mail =~ $NOREPLY_RE ]] || drop "tagger mail is not a GitHub noreply address: removed"
  git -C "$c" -c gpg.ssh.allowedSignersFile="$allowed" verify-tag "$t" 2>&1 | LC_ALL=C cat -v ||
    true
  git -C "$c" -c gpg.ssh.allowedSignersFile="$allowed" verify-tag "$t" >/dev/null 2>&1 ||
    drop "the signature does not verify with docs/allowed_signers: removed"
  say "$t: signed, on $(git -C "$c" log -1 --format='%h %s' | cut -c1-80)"
  read -r -p "push tag $t to origin? [y/N] " ans < /dev/tty || ans=n
  if yes_answer "$ans"; then
    git -C "$c" push origin "refs/tags/$t"
    say "pushed: $t"
  else
    say "not pushed (later: git -C $c push origin refs/tags/$t)"
  fi
}

case "${1:-}" in
  key)      shift; [[ $# -eq 0 ]] || die "usage: $0 key"; cmd_key ;;
  selftest) shift; [[ $# -eq 0 ]] || die "usage: $0 selftest"; cmd_selftest ;;
  sign)     shift; cmd_sign "$@" ;;
  push)     shift; cmd_push "$@" ;;
  *)        sed -n '2,21p' "$0"; exit 2 ;;
esac

#!/bin/sh
# A Better Antivirus installer for Linux.
#
#   curl -fsSL https://update.abetterantivirus.com/install.sh | sh
#
# Downloads the latest release for this machine from ABA's update site
# (update.abetterantivirus.com), the way the automatic updates do: the site's
# release manifest and the release's SHA256SUMS-linux.txt must each carry a
# valid signature from one of ABA's release keys (the same keys the automatic
# updates check, their public halves written out below). Then it checks the
# download against that list, and runs `sudo aba install`.
# Afterwards `aba` works in this terminal.
#
# Pass setup's options after sh -s --, e.g.:
#   curl -fsSL …/install.sh | sh -s -- install --yes --preset strict
# (ABA_ARGS='install --yes …' still works too, for install, --yes,
# --keep-settings, --preset strict|balanced and --netshield=… only, and is
# shown before sudo.) An older release than the one installed is refused
# unless the first option is --downgrade.
# NetShield's block lists for an unattended install (with --yes):
#   ABA_NETSHIELD=malware,ads   (or default, all, off)
#
# For testing a local copy of a release's files (only from this machine,
# never from the internet), and only when started that way on purpose:
#   sh install.sh --test-release http://127.0.0.1:PORT (or file:///dir) TAG KEY.pem
# with TAG naming the release and KEY.pem the public key it was signed with
# (- for ABA's own release keys).
# (No manifest then: the release is the one named.) The published one-liner
# never does this, and nothing in the environment can switch it on.

set -eu

# Settings in the environment that make the shell run commands of their own
# as it goes (a trace prompt, a start-up file) are switched off here, before
# anything else (round 3). A copy started from a file starts again at once
# with a clean environment: only the terminal, the language, the home
# folder, a proxy and the setup options below are kept. (Piped in there is
# no file to start again from, and the shell may already have run one such
# command before this line: for that, start the shell itself clean:
#   curl -fsSL https://update.abetterantivirus.com/install.sh | env -i HOME="$HOME" TERM="$TERM" PATH=/usr/bin:/bin sh
# Whatever the environment says, what's installed is checked against ABA's
# own keys, written below, by the part that runs as root.)
set +xv
unset PS4 ENV BASH_ENV CDPATH GLOBIGNORE 2>/dev/null || true
IFS=$(printf ' \t\nx'); IFS=${IFS%x}
# (The mark that it has started again is this very process's number and its
# parent's, the same after exec: a value set beforehand can't know them.)
if [ "${ABA_INSTALL_CLEAN:-}" != "$$.$PPID" ] && [ -f "$0" ] && [ -r "$0" ]; then
  case $0 in
  *install*.sh)
    exec /usr/bin/env -i ABA_INSTALL_CLEAN="$$.$PPID" HOME="${HOME:-/}" TERM="${TERM:-dumb}" LANG="${LANG:-C.UTF-8}" \
      ${LC_ALL:+"LC_ALL=$LC_ALL"} ${http_proxy:+"http_proxy=$http_proxy"} ${https_proxy:+"https_proxy=$https_proxy"} \
      ${HTTP_PROXY:+"HTTP_PROXY=$HTTP_PROXY"} ${HTTPS_PROXY:+"HTTPS_PROXY=$HTTPS_PROXY"} \
      ${all_proxy:+"all_proxy=$all_proxy"} ${ALL_PROXY:+"ALL_PROXY=$ALL_PROXY"} \
      ${no_proxy:+"no_proxy=$no_proxy"} ${NO_PROXY:+"NO_PROXY=$NO_PROXY"} ${ABA_ARGS+"ABA_ARGS=$ABA_ARGS"} \
      ${ABA_NETSHIELD+"ABA_NETSHIELD=$ABA_NETSHIELD"} PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/sh "$0" "$@" ;;
  esac
fi
unset ABA_INSTALL_CLEAN

# Where /bin/sh is bash (Fedora, Arch…), functions exported into the
# environment would stand in for the commands below: none is used. (unset is
# a special built-in: no function can take its place in a POSIX shell.)
unset -f printf echo test [ command cd read type pwd kill wait true false cat awk sed head tail tr cut wc grep \
  openssl base64 mktemp rm cp chmod ls du id sudo sh sha256sum uname curl wget env mkdir sort ln mv 2>/dev/null || true
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

SITE=https://update.abetterantivirus.com
# The oldest release this installer puts on a machine: an older one, even
# signed, is refused (an old manifest served again), unless --downgrade.
MIN_RELEASE=v0.12.3
# ABA's release keys (PEM): internal/update's PublicKey, then NextKeys.
RELEASE_KEYS='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAVLEZ7MWwcu4LFSYPzA71J9M0WWbqQryOGki0GSvuihU=
-----END PUBLIC KEY-----
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEASC7IC0R0KPMKpJ3WN8sxEIO1RnQYPUrJAtif/8SvdTE=
-----END PUBLIC KEY-----
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAul/gh0qnU2YnidyWEM1Z9uVRjeFMdLs5AUgfKAefmg0=
-----END PUBLIC KEY-----'
BUILTIN_KEYS=$RELEASE_KEYS

if [ -t 1 ]; then G=$(printf '\033[32m'); R=$(printf '\033[31m'); D=$(printf '\033[2m'); N=$(printf '\033[0m'); else G=; R=; D=; N=; fi
say()  { printf ' %s✓%s %s  %s%s%s\n' "$G" "$N" "$1" "$D" "${2:-}" "$N"; }
stop() {
  printf '\n %s✗ %s%s\n' "$R" "$1" "$N"
  [ -n "${2:-}" ] && printf '   %s%s%s\n' "$D" "$2" "$N"
  printf '\n'
  exit 1
}

printf "\n A Better Antivirus   %sit's not an antivirus. it's a better one.%s\n\n" "$D" "$N"

[ "$(uname -s)" = Linux ] || stop "This installer is for Linux." "On Windows and macOS, get ABA from https://abetterantivirus.com"
case "$(uname -m)" in
  x86_64|amd64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) stop "There's no build of A Better Antivirus for $(uname -m) yet." ;;
esac
[ -d /run/systemd/system ] || stop "A Better Antivirus needs a system run by systemd, for now."

# An antivirus that takes ABA's program for a threat removes it (or empties
# it, or refuses it) right after it's written: say so, not "download failed".
AV_WHAT="Allow or restore the ABA file in your antivirus, then run the command again. (ABA's files are safe: antivirus apps sometimes flag new security tools. Why: https://abetterantivirus.com/why-antivirus-flags-aba/)"
av_stop() { stop "Your antivirus probably blocked or removed ABA's program ($1)." "$AV_WHAT"; }

fetch() { # fetch URL FILE
  case "$1" in
    file://*) cp "${1#file://}" "$2" ;;
    *)
      # (-q, --no-config: not your .curlrc or .wgetrc, which other programs
      # running as you can change.)
      if command -v curl >/dev/null 2>&1; then curl -q -fsS --proto '=https,http' --max-time 300 -o "$2" "$1"
      elif command -v wget >/dev/null 2>&1; then
        if wget --help 2>&1 | grep -q -- --no-config; then wget --no-config -q --max-redirect=0 -T 300 -O "$2" "$1"
        else wget -q --max-redirect=0 -T 300 -O "$2" "$1"; fi
      else stop "Neither curl nor wget is installed." "Install one of them and run the command again."
      fi ;;
  esac
}

# A local copy of a release, for tests: only from this machine, and only
# from this script's own command line (never the environment, which other
# programs running as you can set).
BASE=""
TEST_RELEASE=""
if [ "${1:-}" = --test-release ]; then
  [ $# -ge 4 ] || stop "--test-release needs a folder or address, a release name and a key file."
  case "$2" in
    http://127.0.0.1:*|http://localhost:*|file:///*) ;;
    *) stop "--test-release may only point at this machine." ;;
  esac
  TEST_RELEASE=1; BASE=${2%/}; TAG=$3
  if [ "$4" = - ]; then
    printf '\n %s!! TEST MODE: the release comes from %s (checked against ABA'"'"'s release keys).%s\n\n' "$R" "$BASE" "$N"
  else
    [ -f "$4" ] || stop "--test-release: there's no key file $4."
    RELEASE_KEYS=$(cat "$4")
    printf '\n %s!! TEST MODE: the release comes from %s and its signature is checked\n    against %s, NOT against ABA'"'"'s release keys. Never use this to install\n    ABA for real.%s\n\n' "$R" "$BASE" "$4" "$N"
  fi
  shift 4
fi
DOWNGRADE=""
if [ "${1:-}" = --downgrade ]; then DOWNGRADE=1; shift; fi
[ -n "$TEST_RELEASE" ] || for v in ABA_RELEASE_URL ABA_TAG ABA_RELEASE_KEY; do
  if eval "[ -n \"\${$v:-}\" ]"; then
    printf ' %s!%s %s is set in your environment and is ignored: ABA installs from %s.\n' "$R" "$N" "$v" "${SITE#https://}"
  fi
done

DIR=$(mktemp -d "${TMPDIR:-/tmp}/aba-install.XXXXXX")
trap 'rm -rf "$DIR"' EXIT INT TERM

command -v openssl >/dev/null 2>&1 || stop "openssl is needed to check the release's signature." "Install it (it's the openssl package) and run the command again."
# One PEM file per release key.
printf '%s\n' "$RELEASE_KEYS" | awk -v d="$DIR" '/BEGIN PUBLIC KEY/ { n++ } n { print > (d "/key" n ".pem") }'
ls "$DIR"/key*.pem >/dev/null 2>&1 || stop "This installer carries no release key."
# signed FILE SIGFILE: FILE carries a valid signature (base64) by one of the
# release keys; KEY is set to that key's PEM file.
KEY=""
signed() {
  base64 -d "$2" > "$DIR/sig.bin" 2>/dev/null || return 1
  for k in "$DIR"/key*.pem; do
    if openssl pkeyutl -verify -pubin -inkey "$k" -rawin -in "$1" -sigfile "$DIR/sig.bin" >/dev/null 2>&1; then KEY=$k; return 0; fi
  done
  if ! openssl pkeyutl -help 2>&1 | grep -q rawin; then
    stop "This openssl is too old to check the release's signature (it needs OpenSSL 3)." "Install a newer openssl, or install ABA's .deb or .rpm package from https://abetterantivirus.com instead."
  fi
  return 1
}
sha256() { sha256sum "$1" | cut -d' ' -f1; }
# older A B: release A (vX.Y.Z) is older than B.
older() {
  a=${1#v}; b=${2#v}
  for i in 1 2 3; do
    x=$(printf '%s' "$a" | cut -d. -f"$i"); y=$(printf '%s' "$b" | cut -d. -f"$i")
    [ "${x:-0}" -lt "${y:-0}" ] && return 0
    [ "${x:-0}" -gt "${y:-0}" ] && return 1
  done
  return 1
}

SUMS=SHA256SUMS-linux.txt
LISTSUM=""
if [ -z "$BASE" ]; then
  # Which release is the latest: the site's stable manifest, signed with a
  # release key (the site itself isn't trusted).
  fetch "$SITE/stable/latest.json" "$DIR/latest.json" 2>/dev/null \
    || stop "Couldn't reach ${SITE#https://} to find the latest release." "Check your internet connection and run the command again."
  [ "$(wc -c < "$DIR/latest.json")" -le 65536 ] || stop "The update site's release manifest is too large; not going on."
  # {"manifest": "<base64>", "signature": "<base64>"}, one field per line.
  sed -n 's/^[[:space:]]*"manifest":[[:space:]]*"\([A-Za-z0-9+/=]*\)".*/\1/p' "$DIR/latest.json" | head -n 1 | base64 -d > "$DIR/manifest.json" 2>/dev/null || true
  sed -n 's/^[[:space:]]*"signature":[[:space:]]*"\([A-Za-z0-9+/=]*\)".*/\1/p' "$DIR/latest.json" | head -n 1 > "$DIR/manifest.sig"
  [ -s "$DIR/manifest.json" ] && signed "$DIR/manifest.json" "$DIR/manifest.sig" \
    || stop "The update site's release manifest isn't signed with ABA's key, so nothing was downloaded." "Run the command again. If it keeps happening, please let us know."
  # Signed, so written by ABA's release tool: one field per line.
  field() { sed -n 's/^  "'"$1"'": \(.*\),\{0,1\}$/\1/p' "$DIR/manifest.json" | sed 's/,$//' | head -n 1; }
  [ "$(field kind)" = '"aba-update-manifest"' ] && [ "$(field schema)" = 1 ] && [ "$(field channel)" = '"stable"' ] \
    || stop "The update site's release manifest isn't one this installer understands, so nothing was downloaded." "Get the newest installer and run it again."
  TAG=$(field version | tr -d '"')
  LISTSUM=$(sed -n 's/^    "'"$SUMS"'": "\([0-9a-fA-F]\{64\}\)",\{0,1\}$/\1/p' "$DIR/manifest.json" | head -n 1 | tr 'A-F' 'a-f')
  BASE="$SITE/releases/$TAG"
fi
case "$TAG" in *[!A-Za-z0-9._-]*|"") stop "The release has an odd name ($TAG); not going on." ;; esac
if [ -z "$TEST_RELEASE" ]; then
  VN='\(0\|[1-9][0-9]\{0,5\}\)'
  printf '%s\n' "$TAG" | grep -qx "v$VN\.$VN\.$VN" || stop "The release has an odd name ($TAG); not going on."
  [ -n "$LISTSUM" ] || stop "Release $TAG has no build for Linux yet." "Try again later."
  # Never back to an older release by surprise: not older than this
  # installer knows of, nor than the one installed (a signed manifest from
  # before, served again, would do just that).
  HAVE=$(/usr/local/lib/file-access-monitor/aba --version 2>/dev/null | grep -o 'v\{0,1\}[0-9]\{1,6\}\.[0-9]\{1,6\}\.[0-9]\{1,6\}' | head -n 1 || true)
  if [ -z "$DOWNGRADE" ]; then
    older "$TAG" "$MIN_RELEASE" && stop "The update site offered $TAG, older than $MIN_RELEASE: not going on." "Run the command again later. To go back to an older release on purpose: sh -s -- --downgrade"
    [ -n "$HAVE" ] && older "$TAG" "v${HAVE#v}" && stop "The update site offered $TAG, older than the ABA installed here ($HAVE): not going on." "To go back to an older release on purpose: curl … | sh -s -- --downgrade"
  fi
  say "Latest release: $TAG" "signed manifest from ${SITE#https://}"
fi

NAME="aba_${TAG}_linux_${ARCH}"
fetch "$BASE/$SUMS" "$DIR/$SUMS" && fetch "$BASE/$SUMS.sig" "$DIR/$SUMS.sig" \
  || stop "The download didn't finish." "Check your internet connection and run the command again."

# The checksum list must be signed with ABA's release key too, and be the
# very list the signed manifest names.
signed "$DIR/$SUMS" "$DIR/$SUMS.sig" && { [ -z "$LISTSUM" ] || [ "$(sha256 "$DIR/$SUMS")" = "$LISTSUM" ]; } \
  || stop "The release's checksum list isn't signed with ABA's key, so nothing was run." "Run the command again. If it keeps happening, please let us know."
say "Signed with ABA's release key" "ed25519"
RELEASE_KEY=$(cat "$KEY")

fetch "$BASE/$NAME" "$DIR/aba" \
  || stop "Release $TAG has no build for this machine ($ARCH), or the download didn't finish." "Check your internet connection and run the command again."
[ -s "$DIR/aba" ] || av_stop "it was gone right after the download"
say "Downloaded $TAG" "$(du -k "$DIR/aba" | cut -f1) KB, $ARCH"

WANT=$(awk -v n="$NAME" '{ f = $2; sub(/^\*/, "", f) } f == n && length($1) == 64 { print tolower($1); exit }' "$DIR/$SUMS")
[ -s "$DIR/aba" ] || av_stop "it was gone right after the download"
GOT=$(sha256 "$DIR/aba")
[ -n "$WANT" ] && [ "$WANT" = "$GOT" ] || stop "The download doesn't match the release's signed checksum, so it was not run." "Run the command again. If it keeps happening, please let us know."
say "Checksum matches the signed list" "SHA-256"
chmod 755 "$DIR/aba"
# Where the baits go: a plain data file next to the program, checked the
# same way (a release from before it has none: ABA then fetches it itself).
PLACES=-
PWANT=$(awk '{ f = $2; sub(/^\*/, "", f) } f == "bait-places.txt" && length($1) == 64 { print tolower($1); exit }' "$DIR/$SUMS")
if [ -n "$PWANT" ]; then
  fetch "$BASE/bait-places.txt" "$DIR/bait-places.txt" \
    || stop "The download didn't finish." "Check your internet connection and run the command again."
  [ "$(sha256 "$DIR/bait-places.txt")" = "$PWANT" ] \
    || stop "The download doesn't match the release's signed checksum, so it was not run." "Run the command again. If it keeps happening, please let us know."
  PLACES=bait-places.txt
fi

SUDO=""
if [ "$(id -u)" != 0 ]; then
  command -v sudo >/dev/null 2>&1 || stop "Setting ABA up needs root, and sudo isn't here." "Run this as root instead."
  SUDO=sudo
fi
if [ "$*" = install ]; then
  printf ' %s›%s Starting setup  %ssudo asks for your password%s\n' "$G" "$N" "$D" "$N"
fi
# Piped into sh, this script's input is the script: setup asks its questions
# on the terminal instead, when there is one.
IN=/dev/null
if (exec </dev/tty) 2>/dev/null; then IN=/dev/tty; fi
# What aba is run with: this script's own arguments (sh -s -- install --yes),
# else ABA_ARGS. Only setting ABA up (install) or --version: whatever set
# ABA_ARGS doesn't get to run something else as root, and it's said out
# loud before sudo asks.
if [ $# -eq 0 ] && [ -n "${ABA_ARGS:-}" ]; then
  # Only these from the environment: setting ABA up as it is, unattended,
  # at the Balanced or Strict level, NetShield's lists; never a weaker one.
  set -f
  # shellcheck disable=SC2086 # ABA_ARGS is a list of words on purpose
  set -- $ABA_ARGS
  set +f
  prev=""
  for a in "$@"; do
    case "$prev:$a" in
      :install|:--version|*:--yes|*:--keep-settings|--preset:strict|--preset:balanced|*:--preset|*:--preset=strict|*:--preset=balanced) ;;
      *:--netshield=*) case "${a#--netshield=}" in *[!a-z,]*|'') stop "ABA_ARGS: odd NetShield lists ($a)." ;; esac ;;
      *) stop "ABA_ARGS may only hold install, --yes, --keep-settings, --preset strict or balanced, and --netshield=…; it has \"$a\"." "Pass other options yourself: curl … | sh -s -- install …" ;;
    esac
    prev=$a
  done
  [ "$prev" != --preset ] || stop "ABA_ARGS: --preset needs strict or balanced."
  printf ' %s!%s Using ABA_ARGS from your environment: %s\n' "$R" "$N" "$*"
fi
[ $# -gt 0 ] || set -- install
case "$1" in
  install|--version) ;;
  *) stop "This installer only sets ABA up (install); it was asked to run \"$1\"." "Run aba yourself for anything else, once it's installed." ;;
esac
SHIELD=""
if [ -n "${ABA_NETSHIELD:-}" ]; then
  case "$ABA_NETSHIELD" in *[!a-z,]*) stop "ABA_NETSHIELD must be lists separated by commas, like malware,ads (or default, all, off)." "" ;; esac
  SHIELD="--netshield=$ABA_NETSHIELD"
fi
# Everything above ran as you, in a folder that is yours: any program running
# as you could swap the files there between those checks and sudo. So, as
# root: copy them into a folder only root can change, check the signature and
# the checksum again on those copies, and run that copy.
# shellcheck disable=SC2016 # expanded by the root shell, not here
AS_ROOT='set -eu
unset -f printf test [ command cat awk cp mktemp rm chmod base64 openssl sha256sum cut 2>/dev/null || true
PATH=/usr/sbin:/usr/bin:/sbin:/bin
key=$1 name=$2 sums=$3 src=$4 places=$5 listsum=$6; shift 6
R=""
trap '"'"'[ -z "$R" ] || rm -rf "$R"'"'"' EXIT INT TERM
refuse() { echo "$1: nothing was run." >&2; exit "$2"; }
# A new folder only root can change, where programs may run (some systems
# mount /var/tmp or /tmp noexec): /usr/local/lib first, where ABA goes anyway.
for d in /usr/local/lib /var/lib /root /var/tmp; do
  [ -d "$d" ] || continue
  R=$(mktemp -d "$d/aba-install.XXXXXX" 2>/dev/null) || { R=""; continue; }
  # (-P: a link left in your folder is copied as a link, and refused below.)
  cp -P "$src/aba" "$R/aba" && cp -P "$src/$sums" "$R/sums" && cp -P "$src/$sums.sig" "$R/sums.sig" || { [ -s "$src/aba" ] || refuse "aba was taken away (an antivirus?)" 225; refuse "Couldn'"'"'t copy the download" 90; }
  [ -s "$R/aba" ] || refuse "aba was taken away right after it was copied (an antivirus?)" 225
  for f in aba sums sums.sig; do
    if [ -L "$R/$f" ] || [ ! -f "$R/$f" ]; then refuse "The download isn'"'"'t plain files any more (a link was put in its place)" 90; fi
  done
  # ABA'"'"'s own release keys, written into this very script (not handed
  # over from your side), unless this is a test run with a key of its own.
  if [ "$key" = - ]; then key=$builtin; fi
  printf "%s\n" "$key" | awk -v d="$R" '"'"'/BEGIN PUBLIC KEY/ { n++ } n { print > (d "/key" n ".pem") }'"'"'
  base64 -d "$R/sums.sig" > "$R/sig.bin" 2>/dev/null || refuse "The release signature changed after it was checked" 90
  ok=""
  for k in "$R"/key*.pem; do
    if openssl pkeyutl -verify -pubin -inkey "$k" -rawin -in "$R/sums" -sigfile "$R/sig.bin" >/dev/null 2>&1; then ok=1; fi
  done
  [ -n "$ok" ] || refuse "The checksum list changed after it was checked" 90
  if [ "$listsum" != - ] && [ "$(sha256sum "$R/sums" | cut -d" " -f1)" != "$listsum" ]; then
    refuse "The checksum list isn'"'"'t the one the signed manifest names" 90
  fi
  want=$(awk -v n="$name" '"'"'{ f = $2; sub(/^\*/, "", f) } f == n && length($1) == 64 { print tolower($1); exit }'"'"' "$R/sums")
  got=$(sha256sum "$R/aba" | cut -d" " -f1)
  [ -n "$want" ] && [ "$want" = "$got" ] || refuse "aba changed after it was checked (another program swapped it)" 91
  if [ "$places" != - ]; then
    cp -P "$src/$places" "$R/$places" || refuse "Couldn'"'"'t copy the download" 90
    if [ -L "$R/$places" ] || [ ! -f "$R/$places" ]; then refuse "The download isn'"'"'t plain files any more (a link was put in its place)" 90; fi
    want=$(awk -v n="$places" '"'"'{ f = $2; sub(/^\*/, "", f) } f == n && length($1) == 64 { print tolower($1); exit }'"'"' "$R/sums")
    got=$(sha256sum "$R/$places" | cut -d" " -f1)
    [ -n "$want" ] && [ "$want" = "$got" ] || refuse "$places changed after it was checked (another program swapped it)" 91
    chmod 644 "$R/$places"
  fi
  chmod 700 "$R/aba"
  # Checked: now see that it can start here (exit 126 where programs may not).
  if "$R/aba" --version >/dev/null 2>&1; then break; fi
  [ -s "$R/aba" ] || refuse "aba was taken away when it started (an antivirus?)" 225
  rm -rf "$R"; R=""
done
[ -n "$R" ] || refuse "No folder here lets ABA run as root" 92
"$R/aba" "$@"'
set +e
AS_ROOT="builtin='$BUILTIN_KEYS'
$AS_ROOT"
ROOT_KEY=-
[ -z "$TEST_RELEASE" ] || ROOT_KEY=$RELEASE_KEY
# shellcheck disable=SC2086 # SHIELD is empty or one word
$SUDO sh -c "$AS_ROOT" sh "$ROOT_KEY" "$NAME" "$SUMS" "$DIR" "$PLACES" "${LISTSUM:--}" "$@" $SHIELD <"$IN"
CODE=$?
set -e
printf '\n'
if [ "$CODE" = 0 ] && [ -x /usr/local/lib/file-access-monitor/aba ]; then
  say "A Better Antivirus is installed."
  printf '   %sType%s aba%s for the dashboard, or%s aba test%s to watch it catch a fake stealer.%s\n\n' "$D" "$G" "$D" "$G" "$D" "$N"
  # (The app's own hint is inside its window, which a screen reader can't
  # reach until this is switched on.)
  [ -e /usr/local/lib/file-access-monitor/screen-reader.on ] ||
    printf '   %sUsing a screen reader? ABA'"'"'s window keeps them out until you run%s sudo aba screen-reader on%s (then restart ABA).%s\n\n' "$D" "$G" "$D" "$N"
elif [ "$CODE" = 225 ]; then
  # (225: aba, or the steps above as root, found an antivirus took a file.)
  printf ' %s✗ Your antivirus probably blocked or removed one of ABA'"'"'s files.%s\n   %s%s%s\n\n' "$R" "$N" "$D" "$AV_WHAT" "$N"
  exit "$CODE"
elif [ "$CODE" != 0 ]; then
  printf ' %s✗ Setup didn'"'"'t finish (exit code %s).%s  %sRun the command again to retry.%s\n\n' "$R" "$CODE" "$N" "$D" "$N"
  exit "$CODE"
fi

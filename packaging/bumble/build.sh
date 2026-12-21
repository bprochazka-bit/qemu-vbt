#!/bin/bash
# Build python3-bumble for Debian 13 (trixie) and an offline install bundle.
#
# Bumble (https://github.com/google/bumble) is Google's pure-Python
# Bluetooth host stack; the simulators use it to play speakers, keyboards,
# watches and sensors on a vbt medium. Debian packages it only in forky/sid,
# so this rebuilds Debian's own source package on trixie, pinned to one
# version and checked against fixed SHA-256 sums:
#
#   python-bumble 0.0.238-1 (sid)  ->  python3-bumble 0.0.238-1~trixie1
#
# Two changes to the Debian packaging, both forced by trixie's debhelper
# (13.24, which has no compat 14):
#   - debhelper-compat (= 14) -> (= 13)
#   - list ${python3:Depends} / ${misc:Depends} in debian/control, which
#     compat 14 would have added by itself (without them the .deb depends on
#     nothing but python3-typing-extensions).
# The upstream test suite runs during the build (dpkg-buildpackage).
#
# Output, in OUT (default ./out):
#   bumble-<version>/                 the offline bundle
#     python3-bumble_<ver>_all.deb
#     deps/*.deb                      every dependency not in a base system
#     Packages.gz, SHA256SUMS
#     install.sh                      installs from the bundle, offline
#   bumble-<version>.tar.gz           the same, as one file to carry
#
# Needs: a trixie host with network access (sources + build deps + the
# dependency debs) and sudo for apt-get build-dep. Usage:
#   packaging/bumble/build.sh [OUT]
set -euo pipefail

UPSTREAM=0.0.238
DEBREV=1
LOCALREV="~trixie1"
POOL=https://deb.debian.org/debian/pool/main/p/python-bumble
declare -A SHA256=(
  [python-bumble_${UPSTREAM}.orig.tar.xz]=ec168e6aaca338c6e800738656dff2887d91d83595c3ca2c8ec8b376e8c98c70
  [python-bumble_${UPSTREAM}-${DEBREV}.debian.tar.xz]=659fcf017e6fb9979a1c8d526eb8b822ab6717c0d8f8285359f8fc94d7e72ffc
)
VERSION="${UPSTREAM}-${DEBREV}${LOCALREV}"
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$(realpath -m "${1:-./out}")
WORK=$(mktemp -d)
trap 'rm -rf "${WORK:?}"' EXIT

say() { printf '\n== %s\n' "$*"; }

say "sources (pinned SHA-256)"
mkdir "$WORK/src"
for f in "${!SHA256[@]}"; do
  curl -fsSL -o "$WORK/src/$f" "$POOL/$f"
  echo "${SHA256[$f]}  $WORK/src/$f" | sha256sum -c --quiet
  echo "ok $f"
done

say "unpack + trixie changes"
mkdir "$WORK/build"
tar -C "$WORK/build" -xf "$WORK/src/python-bumble_${UPSTREAM}.orig.tar.xz"
TREE="$WORK/build/python-bumble-${UPSTREAM}"
tar -C "$TREE" -xf "$WORK/src/python-bumble_${UPSTREAM}-${DEBREV}.debian.tar.xz"
python3 -I "$HERE/trixie-control.py" "$TREE/debian/control"
{
  printf 'python-bumble (%s) trixie; urgency=medium\n\n' "$VERSION"
  printf '  * Rebuild for Debian 13 (trixie), for offline install (Nyxus).\n'
  printf '  * Build with debhelper compat 13 (trixie has no compat 14), and list\n'
  printf '    ${python3:Depends} and ${misc:Depends} explicitly (compat 14 adds them).\n\n'
  printf ' -- Nyxus build <root@localhost>  %s\n\n' "$(date -R)"
  cat "$TREE/debian/changelog"
} > "$WORK/changelog" && mv "$WORK/changelog" "$TREE/debian/changelog"

say "build deps"
(cd "$TREE" && sudo DEBIAN_FRONTEND=noninteractive apt-get -y -q build-dep . >/dev/null)

say "dpkg-buildpackage (runs the upstream tests)"
(cd "$TREE" && dpkg-buildpackage -us -uc -b > "$WORK/build.log" 2>&1) || {
  tail -40 "$WORK/build.log"; exit 1; }
grep -E '[0-9]+ passed' "$WORK/build.log" | tail -1
DEB="$WORK/build/python3-bumble_${VERSION}_all.deb"
dpkg-deb -f "$DEB" Depends | grep -q python3-pyee || {
  echo "the .deb lost its dependencies: $(dpkg-deb -f "$DEB" Depends)" >&2; exit 1; }

say "offline bundle"
B="$OUT/bumble-${VERSION}"
rm -rf "${B:?}"; mkdir -p "$B/deps"
cp "$DEB" "$B/"
# The dependency closure, minus what the target already has: Essential
# packages and python3 itself with everything it pulls in (the target runs
# Nyxus, so it has python3). install.sh lets apt choose from the rest, so a
# target that already has a package (any version) simply keeps it.
closure() {
  apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts \
    --no-breaks --no-replaces --no-enhances "$@" \
    | grep -v '^ ' | grep -v '^<' | sed 's/:any$//' | sort -u
}
mapfile -t direct < <(dpkg-deb -f "$DEB" Depends | tr ',' '\n' \
  | sed 's/^ *//;s/[ (].*//;s/:any$//' | grep . | grep -vx python3)
mapfile -t base < <(closure python3; dpkg-query -W -f='${Package} ${Essential}\n' \
  | awk '$2=="yes"{print $1}')
mapfile -t need < <(comm -23 <(closure "${direct[@]}") <(printf '%s\n' "${base[@]}" | sort -u))
printf 'bundling: %s\n' "${need[*]}"
(cd "$B/deps" && apt-get download -q "${need[@]}" >/dev/null)
(cd "$B" && dpkg-scanpackages -m . /dev/null 2>/dev/null | gzip -9 > Packages.gz)
install -m 0755 "$HERE/install.sh" "$B/install.sh"
cp "$HERE/README.md" "$B/README.md"
cp "$WORK/build.log" "$B/build.log"
(cd "$B" && find . -name '*.deb' -o -name install.sh -o -name Packages.gz \
  | sort | xargs sha256sum > SHA256SUMS)
tar -C "$OUT" -czf "$OUT/bumble-${VERSION}.tar.gz" "bumble-${VERSION}"
echo "$(ls "$B/deps" | wc -l) dependency debs; bundle $(du -sh "$B" | cut -f1)"
echo "$B"
echo "$OUT/bumble-${VERSION}.tar.gz"

#!/bin/bash
# Install python3-bumble from this bundle, with no network.
#
# The bundle is a flat apt repository. apt is pointed at it alone (a private
# source list and list cache, so the system's apt state is not touched) and
# asked for python3-bumble: it installs only the dependencies this machine
# lacks, and never downgrades one it already has.
#
#   sudo ./install.sh            install / upgrade
#   ./install.sh --check         verify the bundle's SHA256SUMS only
set -euo pipefail
DIR=$(cd "$(dirname "$0")" && pwd)

(cd "$DIR" && sha256sum -c --quiet SHA256SUMS) || {
  echo "bundle checksum mismatch: copy it again" >&2; exit 1; }
[[ "${1:-}" == "--check" ]] && { echo "bundle OK"; exit 0; }
[[ $EUID -eq 0 ]] || { echo "run as root (sudo $0)" >&2; exit 1; }

T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
mkdir -p "$T/lists/partial"
echo "deb [trusted=yes] file:$DIR ./" > "$T/sources.list"
APT=(-o Dir::Etc::SourceList="$T/sources.list" -o Dir::Etc::SourceParts=/dev/null
     -o Dir::State::Lists="$T/lists" -o APT::Get::List-Cleanup=0)
apt-get "${APT[@]}" -q update >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get "${APT[@]}" -y -q \
  --no-install-recommends install python3-bumble
dpkg-query -W -f='installed ${Package} ${Version}\n' python3-bumble
python3 -c 'import bumble; print("bumble", bumble.__version__)' 2>/dev/null \
  || python3 -c 'from importlib.metadata import version; print("bumble", version("bumble"))'

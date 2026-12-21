# python3-bumble for Debian 13 (offline)

[Bumble](https://github.com/google/bumble) is Google's pure-Python
Bluetooth host stack. The qemu-vbt simulators use it to act as speakers,
keyboards, mice, watches and sensors on a vbt medium.

Debian packages Bumble only in forky and sid. This directory rebuilds the
sid source package for trixie, pinned to one version, and builds a bundle
that installs with no network.

| | |
|---|---|
| Upstream | bumble **0.0.238** (GitHub tag v0.0.238, 2026-12-11) |
| Debian source | `python-bumble 0.0.238-1` (sid), SHA-256 pinned in `build.sh` |
| This package | `python3-bumble 0.0.238-1~trixie1`, Architecture: all |
| Python | 3.13 (trixie); Bumble needs at least 3.11 |

**Why this version.** 0.0.238 is the newest release. It is the version Debian
ships in sid, and its packaging includes subpackages (for example
`bumble.crypto`) that a plain build of the upstream sdist leaves out. Every
dependency comes from trixie, so nothing is vendored:

- python3-click, -platformdirs, -prompt-toolkit, -pyee, -serial,
  -serial-asyncio, -usb, -usb1, -websockets, -typing-extensions.
- Upstream's pin on cryptography 44 is not needed: Debian drops it, and
  Bumble falls back to its built-in crypto.
- Upstream's pin on libusb-package is not needed: the system libusb is used.

The optional extras are not included: `android` (grpcio) and `auracast`
(lc3py, sounddevice).

**`~trixie1` sorts before `0.0.238-1`.** An official trixie-backports or
forky package of the same version therefore replaces this one cleanly.

## Build (on a trixie host with network)

    packaging/bumble/build.sh /opt/debs

The script:
- downloads the three source files and checks their SHA-256;
- applies two trixie changes (debhelper compat 13, plus explicit
  `${python3:Depends}`);
- installs the build dependencies (sudo);
- runs `dpkg-buildpackage`, which includes the upstream test suite;
- gathers the dependency debs and writes `bumble-<version>/` and
  `bumble-<version>.tar.gz`.

## Install (offline)

    tar xzf bumble-0.0.238-1~trixie1.tar.gz
    sudo bumble-0.0.238-1~trixie1/install.sh

`install.sh`:
- checks `SHA256SUMS`;
- points apt at the bundle only, using a private source list so the system's
  apt state is left alone;
- installs `python3-bumble` plus whatever dependencies the machine lacks.

Packages that are already installed are kept as they are. Run
`./install.sh --check` to verify the bundle without installing.

Check the installed version:

    dpkg-query -W python3-bumble
    python3 -c 'from importlib.metadata import version; print(version("bumble"))'

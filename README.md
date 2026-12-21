# qemu-vbt — Virtual Bluetooth (BLE) Medium for QEMU

A virtual Bluetooth Low Energy medium for QEMU guests: a userspace
fan-out hub plus a QEMU virtual BLE controller device, so a fleet of
50–100 VMs can **advertise** BLE services, **discover** and **pair** with
each other, and **use** those services (GATT) — all over one simulated
2.4 GHz broadcast domain, with no real radios.

It is the Bluetooth sibling of [`qemu-vwifi`](../qemu-vwifi) (virtual
802.11) and [`qemu-ath9k`](../qemu-ath9k) (a QEMU WiFi device model), and
reuses their architecture: a **channel-aware medium hub** that only models
RF fan-out, while each node carries a full controller and the unmodified
host stack does the real work.

## Why this design works

On real silicon the split is: **controller** (Link Layer / baseband, in the
chip) ↔ HCI ↔ **host stack** (L2CAP, ATT/GATT, SMP pairing, in the OS).

qemu-vbt keeps that split intact:

```
   guest: bluetoothd / bluetoothctl / gatttool        ← unmodified BlueZ
        │  HCI
   guest: virtio_bt driver                            ← stock in-tree driver
        │  virtqueues
 ┌──────┴───────────────────────────────────────────┐
 │  QEMU  -device vbt-virtio  (per VM)               │
 │    • BLE controller: HCI + Link Layer             │
 │    • bridges LL PDUs to the medium socket         │
 └──────┬───────────────────────────────────────────┘
        │  Unix socket, length-prefixed wire protocol (vbt.h)
     vbt-medium            ← the shared BLE broadcast domain (this repo)
        │
   ┌────┼─────────┬──────────────┐
   │    │         │              │
 QEMU  QEMU      QEMU      vbt-controller
 VM-A  VM-B      VM-C     (host /dev/vhci bridge)
```

Because the medium only fans out Link-Layer PDUs and the **controller lives
in the device**, everything above HCI — service advertisement, GATT
discovery, and SMP pairing/bonding — runs end-to-end between two real
BlueZ stacks, exactly as it would over the air. The hub never needs to
understand L2CAP, ATT, or SMP.

## Components

| File / Binary | Description |
|---|---|
| `vbt.h` | Shared wire-protocol header (device + hub + controller) |
| `vbt_medium.c` → `vbt-medium` | Userspace medium hub: fans out advertising PDUs, routes connection data point-to-point (CONNECT_IND snoop), models path loss |
| `vbt_ll.c` / `vbt_ll.h` | Portable BLE controller core: HCI LE command engine + Link-Layer state machine, transport-agnostic |
| `vbt_controller.c` → `vbt-controller` | Host bridge: attaches the controller core to Linux `hci_vhci` (`/dev/vhci`) ↔ medium, or (`--h4-listen`) serves it as H4 on a unix socket for a userspace host such as Bumble. Runnable on the host and inside VMs |
| `vbt_vhost_user.c` → `vbt-vhost-user` | vhost-user backend: attaches the same core to **unmodified** QEMU via `vhost-user-device-pci` — no QEMU rebuild |
| `src/` | QEMU `virtio-bluetooth-pci` device model (integrate + build into a QEMU tree) |
| `tests/harness.py` | Userspace regression harness for the hub |
| `scripts/` | Lab bring-up / inspection helpers |

## Building

### Userspace (hub + host controller)

No kernel headers or QEMU tree required:

```bash
make                 # builds vbt-medium and vbt-controller
make test            # test-ll (controller core) + tests/harness.py (hub)
```

See [`BUILD.md`](BUILD.md) for manual build commands. For a one-command
host demo (starts the hub and, as root with `hci_vhci`, two host
controllers):

```bash
make && sudo scripts/lab-demo.sh 2
```

### QEMU device model

The `virtio-bluetooth-pci` device is compiled as part of a QEMU source
tree. The Makefile drives QEMU's own build for you — point it at a QEMU
checkout (a `git clone` of `qemu/qemu`):

```bash
make qemu QEMU_SRC=/path/to/qemu          # integrate + configure + build
make qemu-test QEMU_SRC=/path/to/qemu     # confirm the device is present
make qemu-upgrade QEMU_SRC=/path/to/qemu  # rebuild + reinstall after edits
```

`make qemu` runs `integrate.sh` (copies the device + shared core into
`hw/bluetooth/` and wires up Meson/Kconfig), configures, and builds.
`make qemu-upgrade` is the quick iterate loop after you edit
`src/vbt_virtio.c` (or pull a newer QEMU): re-integrate, rebuild, reinstall
over the existing binary. `make help` lists every target. See
[`src/README.md`](src/README.md) for details and verification status.

## Usage

### 1. Start the hub

```bash
# Data socket only
./vbt-medium /tmp/vbt.sock

# With a runtime control socket (recommended)
./vbt-medium /tmp/vbt.sock -c /tmp/vbt.ctl

# Also accept inter-hub TCP bridges (multi-host)
./vbt-medium /tmp/vbt.sock -c /tmp/vbt.ctl -t 6550
```

```
Usage: ./vbt-medium <unix-socket-path> [options]
  -c <path>        Control socket path (runtime commands)
  -t <port>        TCP listen port for inter-hub bridges
  -u <host:port>   Connect to an upstream hub (repeatable)
  -C <path>        Initial config file (commands run at startup)
```

The data socket is mode 0666 (any user can attach a VM); the control
socket is 0600.

### 2a. Attach VMs (QEMU device)

Two QEMU devices carry the same controller; both need a QEMU built with
qemu-vbt (see [`src/`](src/README.md)).

**`usb-vbt`, a USB Bluetooth adapter (recommended).** It reports the
standard USB Bluetooth class (E0/01/01), so Linux binds its in-box
`btusb` driver and Windows its in-box `bthusb.sys` ("Generic Bluetooth
Adapter"). Nothing is installed in the guest. It needs a USB controller:

```bash
qemu-system-x86_64 -machine q35 -m 2048 \
  -drive file=vm.qcow2,format=qcow2 \
  -device qemu-xhci,id=usb \
  -device usb-vbt,bus=usb.0,medium=/tmp/vbt.sock,node_id=vm-a \
  -nographic
```

Under libvirt, pass it as JSON in `<qemu:commandline>`, e.g.
`{"driver": "usb-vbt", "bus": "usb.0", "medium": "...", "node_id": "..."}`.
QEMU creates plain-syntax `-device` options before libvirt's JSON ones, so
the plain form fails with "Bus 'usb.0' not found". Options: `bdaddr=`
(written MSB-first), `hci_log=PATH` (a btsnoop trace of every HCI packet,
for `btmon -r` or Wireshark; QEMU's user must be able to write it, e.g.
`/var/log/nyxus/qemu/`), and `bredr=on|off`.

`bredr` (default on) makes the controller dual-mode, like a real dongle.
It reports Classic (BR/EDR) features and accepts the host's Classic setup
(class of device, name, scan mode, SSP, link policy…). Windows needs this:
it stops initialising an LE-only radio ("A required feature (LMP) is not
supported by the adapter"). Dual-mode controllers on one medium talk
Classic to each other: see "Classic (BR/EDR)" below. LE works as before.

**`virtio-bluetooth-pci`.** A virtio device:

```bash
qemu-system-x86_64 -machine q35 -m 512 \
  -drive file=vm.qcow2,format=qcow2 \
  -device virtio-bluetooth-pci,medium=/tmp/vbt.sock,node_id=vm-a \
  -nographic
```

The guest needs the `virtio_bt` driver. Debian's kernel is built without
`CONFIG_BT_VIRTIO` (the device appears in `lspci`, but `modinfo virtio_bt`
is empty and no `hci0` shows up): build it out of tree with the DKMS
package in [`dkms/`](dkms/), no kernel rebuild needed. There is no Windows
driver. This device stays LE-only. To attach VMs **without rebuilding
QEMU**, see the vhost-user backend (next section), which has its own
caveat.

```bash
# advertise a GATT service (peripheral)
sudo bluetoothctl
[bluetooth]# menu advertise
[bluetooth]# power on
[bluetooth]# advertise on
```

### 2a′. Attach VMs without rebuilding QEMU (vhost-user)

Stock QEMU (≥ 8.1) ships a generic `vhost-user-device-pci` that lets an
external process implement a virtio device. `vbt-vhost-user` is that
backend — it wraps the same controller core and bridges to the medium, so
a guest gets a native `virtio_bt` controller with an **unmodified** QEMU:

> **QEMU 10 and later:** the generic device was renamed
> `vhost-user-test-device-pci` and is only built with
> `CONFIG_VHOST_USER_TEST` (off by default). Debian 13's QEMU 10.0 and
> the qemu-vwifi build don't have it (`qemu-system-x86_64 -device help |
> grep vhost-user`), so on those use the in-tree `virtio-bluetooth-pci`.

```bash
# start the backend (it listens; QEMU connects to it)
./vbt-vhost-user --socket /tmp/vbt-vhost.sock --medium /tmp/vbt.sock \
                 --node-id vm-a

# stock qemu-system-x86_64 — no custom device
qemu-system-x86_64 -machine q35 -m 512 \
  -drive file=vm.qcow2,format=qcow2 \
  -chardev socket,id=vbt,path=/tmp/vbt-vhost.sock \
  -device vhost-user-device-pci,chardev=vbt,virtio-id=40,num_vqs=2 \
  -object memory-backend-memfd,id=mem,size=512M,share=on -numa node,memdev=mem \
  -nographic
```

vhost-user requires the guest's RAM to be a shared memory backend (the
`memory-backend-memfd` + `share=on` above) so the backend can map the
virtqueues. Build the backend against QEMU's `libvhost-user`:

```bash
make vbt-vhost-user \
  LIBVHOST_USER=/path/to/qemu/subprojects/libvhost-user \
  LIBVHOST_USER_LIB=/path/to/qemu/build/subprojects/libvhost-user/libvhost-user.a
```

This needs `libvhost-user` (shipped in the QEMU source tree, far lighter
than rebuilding QEMU) but **no** changes to the QEMU binary itself. The
generic `vhost-user-device` is a development device; the controller core
it wraps is unit-tested, and this transport is verified by attaching a
guest.

### 2c. A simulated peer device (no second stack)

To test discovery/GATT from a single node without standing up a second VM
or a vhci controller, run the standalone simulated peripheral. It attaches
to the medium and behaves like a connectable BLE device — advertising a
name + service UUID, answering scans, accepting a connection, and serving
a small GATT database (device name + a battery-level characteristic):

```bash
python3 scripts/sim_peripheral.py /tmp/vbt.sock --name Sensor --uuid 180f -v
```

Your guest can then `scan on` → discover **Sensor** → `connect` → browse
and read its characteristics. It handles the Link-Layer control and ATT
(read/discovery) exchanges, so `scan`, `connect`, and GATT reads work.

It does **not** implement SMP, so it can't complete bonded/encrypted
pairing — a pairing attempt is declined cleanly (`SMP Pairing Not
Supported`) rather than hanging. For real pairing, put a real BlueZ stack
on the medium with the vhci controller below.

### 2b. Attach the host (vhci controller)

The host can join the same medium as a real BlueZ controller, no QEMU
needed:

```bash
sudo modprobe hci_vhci
sudo ./vbt-controller /tmp/vbt.sock --node-id host-a
# BlueZ now shows a new hciN; use bluetoothctl as usual
```

### 2c. Attach a userspace host stack (H4 socket, e.g. Bumble)

`--h4-listen` serves the same controller as an H4 byte stream on a unix
socket instead of `/dev/vhci`. It needs no root and no kernel module, so a
Python host stack can play a device on the medium. One host connects at a
time; when it disconnects, the controller resets for the next one.

```bash
./vbt-controller /tmp/vbt.sock --node-id watch --h4-listen /tmp/watch.h4
python3 -c 'import asyncio; from bumble.transport import open_transport; ...'
#   open_transport("unix:/tmp/watch.h4")  ->  Device.with_hci(...)
```

`--bredr` gives the controller the dual-mode (BR/EDR + LE) feature set.
`packaging/bumble/` builds the pinned python3-bumble .deb for Debian 13.

### 2d. Everyday devices (vbt-sim-bumble)

`vbt-sim-bumble` (`scripts/sim_bumble.py`) plays an ordinary Bluetooth
product on the medium with Bumble over `--h4-listen`:

| Profile | What a guest sees |
|---|---|
| `watch` | Smart watch: Heart Rate (notify), Battery, Current Time, Device Information |
| `fitness-band` | Sports band: Heart Rate every second, Battery |
| `keyboard` | HID-over-GATT keyboard; `--type-text` types into the paired host |
| `mouse` | HID-over-GATT mouse; `--jiggle` moves the pointer |
| `thermometer` | Environmental Sensing (temperature, humidity) and BTHome v2 broadcasts |
| `door-sensor`, `motion-sensor` | BTHome v2 broadcasts of open/closed and motion events |
| `speaker` | Classic A2DP audio sink (SBC), class Loudspeaker; LE Volume Control (encrypted), Battery, Device Information |
| `headphones` | Classic A2DP audio sink (SBC), class Headphones; LE Battery, Device Information |

Every profile uses Just Works bonding. `speaker` and `headphones` are
dual-mode (`--le-only` keeps just their LE side): discoverable and
connectable over Classic, with an A2DP sink in SDP that a PC pairs and
plays audio to. The sim logs what it is played; `--audio-out FILE` keeps
the SBC stream (VLC and ffmpeg play it). Bonds are kept in `--keystore
FILE` (under systemd, `$STATE_DIRECTORY/bt-keys.json` by default),
otherwise in memory. With saved bonds the device pages the PC it was last
paired with when it starts, as a real speaker does when switched on, and
the PC reconnects its audio.

```bash
vbt-sim-bumble /run/vbt/brk.sock --profile keyboard --node-id kbd-1 \
    --type-text 'hello\n' --type-every 60
```

Checked with a stock Debian 13 guest on usb-vbt: BlueZ pairs the keyboard,
the kernel creates an input device, and the typed text arrives as key
events. Windows 10 pairs it too (`tests/e2e/win-pair.ps1`) and installs
"HID Keyboard Device". For the speaker, see "Classic (BR/EDR)" below.

### Classic (BR/EDR)

Dual-mode controllers (`usb-vbt` by default, `vbt-controller --bredr`)
carry Classic between them as `VBT_LL_BR` frames (`vbt.h`): inquiry
(standard, RSSI and extended results with EIR), page and accept, remote
name, ACL links, role switch, sniff, and security: link-key
authentication, Secure Simple Pairing (Just Works, numeric comparison,
passkey entry), legacy PIN pairing, and encryption. As with LE, pairing
and encryption are modelled, not cryptographic: the medium is trusted.
Idle links send a keepalive each second, and a link that hears nothing
for its supervision timeout (20 s unless the host sets another) ends with
Connection Timeout, so a peer that vanishes doesn't leave a dead link. A
controller that shuts down detaches its links (Power Off). LE links do the
same: see "LE link supervision". There is no
SCO/eSCO (no hands-free voice).

### LE link supervision

An idle LE link sends an empty data PDU every 250 ms, as real LE sends one
every connection event. A link that hears nothing for its supervision
timeout ends with Connection Timeout on both sides. The timeout is the one
the central's host asked for: it is carried in CONNECT_IND, and LE
Connection Update changes it on both ends. It is never shorter than 2 s,
though, because a busy host can stall a controller tick for a few hundred
ms and BlueZ asks for 420 ms. A controller only enforces it once its peer
has sent a keepalive, so links to controllers older than this change stay
up as before. A controller that shuts down (vbt-controller exiting, a
device unplugged from QEMU) terminates its links with Power Off. A link
that times out also sends a terminate, which frees the hub's route.

The hub fans Classic frames out like advertising, and each controller
keeps the ones addressed to it. `medium_dump.py` decodes them (`--filter
br`), but leaves them out of its pcap, which is LE Link Layer. An LE
sniffer can't see Classic either.

Checked on Nyxus with in-box drivers (2026-12-20):

* **Debian 13, BlueZ 5.82, `btusb`:** inquiry found the speaker sim with
  class and name. SSP Just Works paired it (unauthenticated key), and SDP
  listed its Audio Sink. Reconnecting authenticated with the stored key
  and encrypted. An L2CAP channel to AVDTP got the sink endpoint back.
  `bluetoothctl connect` needs an audio daemon (PipeWire) in the guest
  to go further, as on real hardware.
* **Windows 10 22H2, `bthusb`:** `win-pair.ps1 -classic -name 'BT
  Speaker' -play 5` found the speaker by inquiry and paired it.
  Windows installed "Speakers (BT Speaker Stereo)" and played a 440 Hz
  tone through its A2DP source. The SBC the sim received had all its
  energy in the lowest subband, as that tone should. After a restart, the
  sim paged Windows; Windows authenticated, opened A2DP and played
  again. When the sim was killed, Windows timed the link out after 20 s;
  when it was stopped cleanly, Windows saw Power Off at once.

### 3. Discover, pair, use services

With one node advertising and another scanning, the flows are the normal
BlueZ ones — nothing bespoke:

```bash
# on a scanning/central node
bluetoothctl
[bluetooth]# scan on           # discover advertised devices
[bluetooth]# pair XX:XX:..     # SMP pairing runs end-to-end
[bluetooth]# connect XX:XX:..
gatttool -b XX:XX:.. --characteristics   # use GATT services
```

## Runtime control

When the hub is started with `-c <path>`, a text control socket accepts
commands. Connect with `socat` or `nc`:

```bash
echo LIST_PEERS | socat - UNIX-CONNECT:/tmp/vbt.ctl
```

| Command | Description |
|---|---|
| `LIST_PEERS` | Nodes: role, last channel, learned addresses, position, counters |
| `LIST_CONNS` | Active connections, keyed by Access Address |
| `SET_POS <node> <x> <y> [z]` | Position a node in metres |
| `SET_TXPOWER <node> <dBm>` | Node TX power |
| `SET_SENS <node> <dBm>` | Node RX sensitivity floor |
| `SET_RSSI <a> <b> <dBm>` | Pin a per-link RSSI |
| `SET_LOSS <a> <b> <prob>` | Pin a per-link loss probability (0..1) |
| `CLEAR_LINK <a> <b>` | Clear per-link overrides |
| `SET_PATHLOSS <exponent>` | Global log-distance path-loss exponent |
| `STATS` | Global counters |
| `SAVE_CONFIG <path>` | Snapshot positions/overrides to a file |
| `HELP` | Full command list |

## Tapping the medium (troubleshooting)

`scripts/medium_dump.py` is a virtual BLE sniffer — the first thing to
reach for when discovery, a connection, or pairing misbehaves. It attaches
to the hub as a **promiscuous monitor** (a hello flag the hub honours by
copying it *every* PDU it forwards — advertising **and** point-to-point
connection data), then decodes each Link-Layer PDU:

```bash
python3 scripts/medium_dump.py /tmp/vbt.sock            # live decode
python3 scripts/medium_dump.py /tmp/vbt.sock -v         # + hex dump
python3 scripts/medium_dump.py /tmp/vbt.sock --filter data
python3 scripts/medium_dump.py /tmp/vbt.sock -w cap.pcap   # Wireshark
```

Sample output:

```
[12:00:01] #1  ADV  ch=37(2402MHz) 1M aa=adv        tx=66:55:44:33:22:11 rssi=-40dBm  ADV_IND AdvA=66:55:44:33:22:11 Flags=0x06 Name='Sensor'
[12:00:01] #2  ADV  ch=37(2402MHz) 1M aa=adv        tx=ff:ee:dd:cc:bb:aa rssi=-40dBm  CONNECT_IND InitA=ff:ee:.. AdvA=66:55:.. AA=0xdeadbeef interval=30.0ms
[12:00:01] #3  DATA ch=9 (2422MHz) 1M aa=0xdeadbeef  tx=66:55:44:33:22:11 rssi=-40dBm  ATT ExchangeMTUReq
```

It decodes advertising PDU types + AD structures (flags, name, UUIDs, TX
power), `CONNECT_IND` parameters, LL control PDUs (encryption, terminate,
feature/version exchange), and L2CAP → ATT/GATT and SMP opcodes — so you
can watch a pairing or GATT exchange PDU by PDU. `-w` writes a
`LINKTYPE_BLUETOOTH_LE_LL` pcap that Wireshark dissects natively. The tap
never participates in routing, so it perturbs nothing on the medium.

## How the medium routes

* **Advertising PDUs** (`ll_type == VBT_LL_ADV`, Access Address
  `0x8E89BED6`) are broadcast to every other node. Each node's controller
  decides whether it is scanning and whether to surface an
  advertisement, so the hub need not track scan state. The propagation
  model can still drop an advertisement a distant node could not hear.

* **Connection setup.** When an initiator sends `CONNECT_IND` on the
  advertising channel, the hub snoops the PDU, extracts the new **Access
  Address** and the advertiser address, and records a connection linking
  the two endpoints. Device addresses are learned from advertising PDUs,
  so the hub knows which peer owns which address.

* **Connection data** (`ll_type == VBT_LL_DATA`) carries that Access
  Address; the hub routes each data PDU only to the *other* endpoint — a
  virtual point-to-point link. Channel hopping within the connection is
  handled by the endpoints and need not be enforced by the hub.

* **Propagation.** With node positions set (`SET_POS`), a log-distance
  path-loss model computes per-link RSSI and drops PDUs below the
  receiver's sensitivity floor. With no positions set, every node hears
  every other at a default strong RSSI — the right default for VMs on one
  host. Per-link `SET_RSSI` / `SET_LOSS` overrides pin specific links for
  fault-injection tests.

## Scaling to 50–100 VMs

The hub is a single-threaded `poll()` loop with per-peer output buffering
and backpressure accounting, sized (`MAX_PEERS`) well above 100 nodes.
Advertising is the dominant load: N advertisers beaconing at ~10 Hz to N
peers is O(N²) PDUs/s, comfortably within a userspace hub's budget at
N≈100. Connection data is point-to-point, so it scales linearly with the
number of active connections. Position-based path loss further prunes
fan-out once a topology is laid out.

## Status

* **LE and Classic.** Dual-mode controllers (`vbt_ll_set_bredr`,
  `usb-vbt`'s default) inquire, page, pair and carry ACL between them
  (see "Classic (BR/EDR)"); LE-only ones ignore Classic frames.
* The **medium hub** and its routing/propagation logic are covered by
  `tests/harness.py`.
* See [`src/README.md`](src/README.md) for the QEMU device's build and
  verification status.
* **End to end (2026-12-20, Nyxus, QEMU 11.0-rc2 + `virtio-bluetooth-pci`):**
  two Debian 13 guests on one medium, stock BlueZ 5.82. Discovery,
  connect, GATT discovery and reads, LE Secure Connections pairing with
  numeric comparison (both sides showed the same passkey), bonding, link
  encryption, and reads of BlueZ's encrypt-/secure-only test
  characteristics; also a guest against `sim_peripheral.py`. Debian's
  kernel ships without `CONFIG_BT_VIRTIO`: build the module with `dkms/`
  (or `make -C /lib/modules/$(uname -r)/build M=$PWD` on a host with the
  same kernel and copy the `.ko` in).
* **`usb-vbt` with in-box drivers (2026-12-20, same setup):** two
  Debian 13 guests on stock `btusb` (no added module) passed the same
  test: discovery, GATT, LE Secure Connections numeric comparison,
  bonding, encrypted and secure reads, with the adapter dual-mode. A
  Windows 10 22H2 guest bound its in-box `bthusb.sys`; the adapter reports
  OK, with LE and Classic. From Windows (`tests/e2e/win-central.ps1`) it
  scanned, found both Linux peripherals, connected, discovered GATT and
  read every open characteristic. Pairing from Windows works from a
  logged-in session with custom pairing (`tests/e2e/win-pair.ps1`); the
  basic `PairAsync` fails at once outside a packaged app.
* Addresses are carried LSB-first, as on HCI and the air; text forms
  (`bdaddr=`, `--bdaddr`, `--addr`, the hub's control commands and logs)
  are written MSB-first like every Bluetooth tool shows them.

## Limitations

- Classic is ACL only: no SCO/eSCO, so no hands-free (HFP/HSP) voice.
  Pairing and encryption are modelled, not cryptographic.
- LE supervision needs both ends on this version: a link to a controller
  that predates LE keepalives (a VM started on an older QEMU) is never
  timed out, as before.
- No regulatory / real-RF modelling — this is a virtual medium.
- The hub must be running for PDUs to flow.
- The propagation model is a coarse log-distance estimate, not a
  MAC-accurate airtime/collision model.

# End-to-end test: two guests on one medium

Guest-side scripts for checking a real BlueZ stack against another one (or
against `scripts/sim_peripheral.py`) over a vbt medium: discovery, connect,
GATT discovery and reads, pairing, bonding, encryption.

Guests: Debian 13 (any distro with BlueZ works) with `bluez`,
`bluez-test-scripts`, `python3-dbus` and `python3-gi`. With the `usb-vbt`
adapter that is all: the stock `btusb` driver binds it. With
`virtio-bluetooth-pci` the guest also needs a `virtio_bt` driver, which
Debian's kernel doesn't build: build the module with `../../dkms/`, or on
a host running the same kernel:

```bash
tar -xJf /usr/src/linux-source-6.12.tar.xz --strip-components=3 \
    --wildcards '*/drivers/bluetooth/virtio_bt.c'
cp ../../dkms/Makefile . && make -C /lib/modules/$(uname -r)/build M=$PWD modules
# copy virtio_bt.ko to the guest's /lib/modules/<kver>/updates/, depmod -a
```

Give each guest a `usb-vbt` (or `virtio-bluetooth-pci`) device on the
same medium, boot, and check `bluetoothctl show` lists the address you
set.

Peripheral guest:

```bash
CAP=DisplayYesNo ./peripheral.sh
```

Central guest:

```bash
./central.py 52:54:00:5E:63:74 DisplayYesNo    # pair with numeric comparison
./central.py 52:54:00:5E:63:74                 # "Just Works" pairing
./central.py C0:FF:EE:00:00:01 nopair          # against sim_peripheral.py
```

With `DisplayYesNo` both agents print the same six-digit passkey. With
"Just Works" the read of BlueZ's *secure* test characteristic fails with
an authentication error: that's correct, since it needs MITM protection
and two no-IO devices can't provide it. Watch the exchange on the host
with `scripts/medium_dump.py <medium.sock>` (add `-w x.pcap` for
Wireshark).

Windows central (Windows 10/11, in-box driver, `usb-vbt` only):

```powershell
powershell -ExecutionPolicy Bypass -File win-central.ps1 -Peer 52:54:00:5E:63:74
```

It lists nearby LE devices, connects, discovers GATT and reads every
readable characteristic, then prints `RESULT OK`. Its pairing step uses
the basic `PairAsync`, which Windows refuses at once outside a packaged
app: it reports `Failed`, and the encrypted characteristics return
`ProtocolError`. `-NoPair` skips that step.

To pair, use `win-pair.ps1` in a logged-in user's session (a scheduled
task with `/IT`, as its header shows). It pairs through custom pairing
with a handler that accepts, compiled with `csc`, which is what Settings
does. Then it lists the devices Windows created and reads one typed line.
With `vbt-sim-bumble --profile keyboard --type-text 'hello\n'` on the
medium, Windows 10 pairs Just Works, installs `HID Keyboard Device` with
its in-box drivers, and the typed text arrives in that console. With
`-classic -name 'BT Speaker' -play 5` it pairs a Classic speaker
(`vbt-sim-bumble --profile speaker`) and plays a 5 s tone to it; `-repair`
forgets an old pairing first, `-playonly` just plays. A
throwaway guest can log in automatically: set the Winlogon
`AutoAdminLogon`, `DefaultUserName` and `DefaultPassword` values. To check whether the adapter is up,
look in Device Manager under Bluetooth, or at the BTHUSB entries in the
System event log, which name what Windows didn't like. `hci_log=` on the
device gives the HCI side.

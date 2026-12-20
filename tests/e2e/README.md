# End-to-end test: two guests on one medium

Guest-side scripts for checking a real BlueZ stack against another one (or
against `scripts/sim_peripheral.py`) over a vbt medium: discovery, connect,
GATT discovery and reads, pairing, bonding, encryption.

Guests: Debian 13 (any distro with BlueZ works) with `bluez`,
`bluez-test-scripts`, `python3-dbus`, `python3-gi`, and a `virtio_bt`
driver. Debian's kernel is built without `CONFIG_BT_VIRTIO`: build the
module with `../../dkms/`, or on a host running the same kernel:

```bash
tar -xJf /usr/src/linux-source-6.12.tar.xz --strip-components=3 \
    --wildcards '*/drivers/bluetooth/virtio_bt.c'
cp ../../dkms/Makefile . && make -C /lib/modules/$(uname -r)/build M=$PWD modules
# copy virtio_bt.ko to the guest's /lib/modules/<kver>/updates/, depmod -a
```

Give each guest a `virtio-bluetooth-pci` device on the same medium, boot,
and check `bluetoothctl show` lists the address you set.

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

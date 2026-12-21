#!/usr/bin/python3
# Central side (run as root in the guest): find PEER, connect, pair, then
# read every readable characteristic and descriptor.
#   central.py PEER_ADDR [NoInputNoOutput|DisplayYesNo|nopair]
# Prints "RESULT OK" on success.
import sys, time, dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
PEER = sys.argv[1].upper()
CAP = sys.argv[2] if len(sys.argv) > 2 else "NoInputNoOutput"
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SystemBus()
om = dbus.Interface(bus.get_object("org.bluez", "/"), "org.freedesktop.DBus.ObjectManager")
AD = "/org/bluez/hci0"
adapter = dbus.Interface(bus.get_object("org.bluez", AD), "org.bluez.Adapter1")
aprops = dbus.Interface(bus.get_object("org.bluez", AD), "org.freedesktop.DBus.Properties")
aprops.Set("org.bluez.Adapter1", "Pairable", True)

class Agent(dbus.service.Object):
    @dbus.service.method("org.bluez.Agent1", in_signature="", out_signature="")
    def Release(self): pass
    @dbus.service.method("org.bluez.Agent1", in_signature="ou", out_signature="")
    def RequestConfirmation(self, dev, pk): step(f"confirm passkey {int(pk):06d}")
    @dbus.service.method("org.bluez.Agent1", in_signature="o", out_signature="")
    def RequestAuthorization(self, dev): pass
    @dbus.service.method("org.bluez.Agent1", in_signature="os", out_signature="")
    def AuthorizeService(self, dev, uuid): pass
    @dbus.service.method("org.bluez.Agent1", in_signature="", out_signature="")
    def Cancel(self): pass
Agent(bus, "/test/agent")
am = dbus.Interface(bus.get_object("org.bluez", "/org/bluez"), "org.bluez.AgentManager1")
am.RegisterAgent("/test/agent", "NoInputNoOutput" if CAP == "nopair" else CAP); am.RequestDefaultAgent("/test/agent")

def objs(): return om.GetManagedObjects()
def dev_path():
    for p, i in objs().items():
        d = i.get("org.bluez.Device1")
        if d and str(d["Address"]).upper() == PEER and p.startswith(AD): return p
def step(msg): print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)
def wait(cond, secs):
    ctx = GLib.MainContext.default(); end = time.time() + secs
    while time.time() < end:
        while ctx.pending(): ctx.iteration(False)
        r = cond()
        if r: return r
        time.sleep(0.1)

# Start clean (a previous run may have bonded).
p = dev_path()
if p: adapter.RemoveDevice(p)
adapter.SetDiscoveryFilter({"Transport": "le"})
t0 = time.time(); adapter.StartDiscovery(); step("scanning")
p = wait(dev_path, 30)
if not p: sys.exit("FAIL: peer not discovered")
props = dbus.Interface(bus.get_object("org.bluez", p), "org.freedesktop.DBus.Properties")
d = props.GetAll("org.bluez.Device1")
step(f"discovered {d['Address']} name={d.get('Name','?')} rssi={d.get('RSSI','?')} "
     f"uuids={[str(u)[4:8] for u in d.get('UUIDs',[])]} after {time.time()-t0:.1f}s")
adapter.StopDiscovery()
dev = dbus.Interface(bus.get_object("org.bluez", p), "org.bluez.Device1")
dev.Connect(timeout=30); step("connected")
wait(lambda: props.Get("org.bluez.Device1", "ServicesResolved"), 30)
step("services resolved")
if CAP != "nopair":
    # Pair asynchronously: bluetoothd asks this process's own agent to
    # confirm the passkey while Pair() is outstanding, and a blocking call
    # would leave the agent unable to answer until the call timed out.
    pair_done = []
    dev.Pair(timeout=30, reply_handler=lambda: pair_done.append("ok"),
             error_handler=lambda e: pair_done.append(f"error {e}"))
    wait(lambda: pair_done, 35)
    step(f"pair: {pair_done[0] if pair_done else 'no reply'}")
wait(lambda: props.Get("org.bluez.Device1", "Paired"), 15)
d = props.GetAll("org.bluez.Device1")
step(f"paired={bool(d['Paired'])} bonded={bool(d.get('Bonded'))}")
fails = 0
for path, i in sorted(objs().items()):
    if not path.startswith(p + "/"): continue
    for kind in ("org.bluez.GattCharacteristic1", "org.bluez.GattDescriptor1"):
        c = i.get(kind)
        if not c: continue
        flags = [str(f) for f in c.get("Flags", [])]
        if not any("read" in f for f in flags): continue
        try:
            v = bytes(dbus.Interface(bus.get_object("org.bluez", path), kind).ReadValue({}))
            step(f"read {path[len(p)+1:]} {str(c['UUID'])[:8]} {','.join(flags)} = {v[:16].hex()} {v[:20]!r}")
        except dbus.exceptions.DBusException as e:
            fails += 1; step(f"FAIL read {path[len(p)+1:]} {str(c['UUID'])[:8]} {','.join(flags)}: {e.get_dbus_message()}")
dev.Disconnect(); step("disconnected")
d = props.GetAll("org.bluez.Device1")
print("RESULT", "OK" if fails == 0 and (d["Paired"] or CAP == "nopair") else f"FAIL ({fails} read failures)")

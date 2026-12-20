#!/usr/bin/python3
# Auto-accepting NoInputNoOutput pairing agent (test VMs only).
import dbus, dbus.service, dbus.mainloop.glib
from gi.repository import GLib
dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
bus = dbus.SystemBus()
class Agent(dbus.service.Object):
    @dbus.service.method("org.bluez.Agent1", in_signature="", out_signature="")
    def Release(self): pass
    @dbus.service.method("org.bluez.Agent1", in_signature="ou", out_signature="")
    def RequestConfirmation(self, dev, pk): print("confirm passkey %06d" % int(pk), flush=True)
    @dbus.service.method("org.bluez.Agent1", in_signature="o", out_signature="")
    def RequestAuthorization(self, dev): print("authorize", dev, flush=True)
    @dbus.service.method("org.bluez.Agent1", in_signature="os", out_signature="")
    def AuthorizeService(self, dev, uuid): print("service", dev, uuid, flush=True)
    @dbus.service.method("org.bluez.Agent1", in_signature="", out_signature="")
    def Cancel(self): pass
Agent(bus, "/test/agent")
am = dbus.Interface(bus.get_object("org.bluez", "/org/bluez"), "org.bluez.AgentManager1")
import sys; am.RegisterAgent("/test/agent", sys.argv[1] if len(sys.argv) > 1 else "NoInputNoOutput"); am.RequestDefaultAgent("/test/agent")
print("agent registered", flush=True)
GLib.MainLoop().run()

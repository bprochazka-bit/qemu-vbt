#!/usr/bin/python3
"""vbt-sim-bumble — everyday Bluetooth devices on the vbt medium.

Plays one of a set of device profiles (a smart watch, a BLE keyboard or
mouse, home sensors, a speaker or headphones) with Google's Bumble host
stack, over a vbt_ll controller on the medium. The guests see an ordinary
device: their stock BlueZ / Windows stacks scan it, connect, pair and use
its GATT services; a keyboard really types and a mouse really moves. The
speaker and headphones are dual-mode: Classic (BR/EDR) A2DP audio sinks
that the guests pair and play audio to, plus their LE services.

    vbt-sim-bumble <medium-socket> --profile watch --node-id watch-1

How it is put together: the launcher starts `vbt-controller <socket>
--h4-listen <private socket>` as its child — the same controller core the
VMs' usb-vbt / virtio adapters run — and drives it with Bumble over that
H4 socket (Bumble's `unix:` transport). Nothing needs root or /dev/vhci.
If either side dies the launcher exits non-zero, so its systemd unit
(nyxus-sim@) restarts the pair.

Needs python3-bumble (packaging/bumble builds a pinned .deb for Debian 13)
and vbt-controller on PATH (or --controller).
"""

import argparse
import asyncio
import json
import math
import os
import random
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time

PROFILES = {
    # profile: (default name, appearance, one-line description)
    "watch":          ("Smart Watch",    0x00C2, "smart watch: heart rate, battery, time, device info"),
    "fitness-band":   ("Fitness Band",   0x00C1, "sports band: heart rate (notifies every second), battery"),
    "keyboard":       ("BT Keyboard",    0x03C1, "HID-over-GATT keyboard; can type --type-text into the host"),
    "mouse":          ("BT Mouse",       0x03C2, "HID-over-GATT mouse; --jiggle moves the pointer"),
    "thermometer":    ("Thermo Sensor",  0x0543, "temperature/humidity sensor: GATT + BTHome broadcasts"),
    "door-sensor":    ("Door Sensor",    0x0548, "door contact: opens/closes, broadcast as BTHome"),
    "motion-sensor":  ("Motion Sensor",  0x0541, "PIR motion: detections broadcast as BTHome"),
    "speaker":        ("BT Speaker",     0x0841, "loudspeaker: Classic A2DP audio sink; LE volume control, battery"),
    "headphones":     ("BT Headphones",  0x0943, "stereo headphones: Classic A2DP audio sink; LE battery"),
}

# Profiles that are also Classic (BR/EDR) devices: Class of Device, from
# the Assigned Numbers (service classes Rendering + Audio; major class
# Audio/Video; minor class Loudspeaker / Headphones).
CLASSIC_COD = {"speaker": 0x240414, "headphones": 0x240418}

# Advertising data types (Core Supplement, Part A).
AD_FLAGS, AD_UUID16_INCOMPLETE, AD_NAME, AD_APPEARANCE, AD_SERVICE_DATA16 = \
    0x01, 0x02, 0x09, 0x19, 0x16
BTHOME_UUID = 0xFCD2           # BTHome v2 (open standard, bthome.io)

# HID report maps (boot-protocol compatible).
KEYBOARD_REPORT_MAP = bytes([
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01,       # Keyboard, report id 1
    0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01,
    0x75, 0x01, 0x95, 0x08, 0x81, 0x02,                   # modifiers
    0x95, 0x01, 0x75, 0x08, 0x81, 0x01,                   # reserved
    0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65,
    0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x81, 0x00,       # 6 keys
    0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05,
    0x91, 0x02, 0x95, 0x01, 0x75, 0x03, 0x91, 0x01,       # LEDs
    0xC0,
])
MOUSE_REPORT_MAP = bytes([
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x01,       # Mouse, report id 1
    0x09, 0x01, 0xA1, 0x00,
    0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
    0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38,
    0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06,  # x, y, wheel
    0xC0, 0xC0,
])
# US layout: char -> (modifier, usage)
_KEYS = {**{c: (0, 0x04 + i) for i, c in enumerate("abcdefghijklmnopqrstuvwxyz")},
         **{c: (0x02, 0x04 + i) for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")},
         **{c: (0, 0x1E + i) for i, c in enumerate("1234567890")},
         **{c: (0x02, 0x1E + i) for i, c in enumerate("!@#$%^&*()")},
         "\n": (0, 0x28), "\t": (0, 0x2B), " ": (0, 0x2C), "-": (0, 0x2D),
         "_": (0x02, 0x2D), "=": (0, 0x2E), "+": (0x02, 0x2E), "[": (0, 0x2F),
         "{": (0x02, 0x2F), "]": (0, 0x30), "}": (0x02, 0x30), "\\": (0, 0x31),
         "|": (0x02, 0x31), ";": (0, 0x33), ":": (0x02, 0x33), "'": (0, 0x34),
         '"': (0x02, 0x34), "`": (0, 0x35), "~": (0x02, 0x35), ",": (0, 0x36),
         "<": (0x02, 0x36), ".": (0, 0x37), ">": (0x02, 0x37), "/": (0, 0x38),
         "?": (0x02, 0x38)}


def U(v):
    """A 16-bit SIG UUID as Bumble wants it."""
    from bumble.core import UUID
    return UUID.from_16_bits(v)


def serial_for(node_id):
    import zlib
    return "SN%08X" % zlib.crc32(node_id.encode())


def log(*a):
    print("vbt-sim-bumble:", *a, file=sys.stderr, flush=True)


def ad(*fields):
    out = b""
    for t, v in fields:
        out += bytes([len(v) + 1, t]) + v
    return out


# --------------------------------------------------------------- the device
class Sim:
    def __init__(self, args, device):
        self.a, self.dev = args, device
        self.battery = max(1, min(100, args.battery))
        self.connected = 0
        self.notify_chars = []      # (characteristic, period s)
        self.packet_id = 0
        self.state = {}             # sensor readings for the broadcasts

    # ---- shared services
    def add_common(self, model):
        from bumble.profiles.battery_service import BatteryService
        from bumble.profiles.device_information_service import DeviceInformationService
        self.dev.add_service(DeviceInformationService(
            manufacturer_name=self.a.manufacturer, model_number=model,
            serial_number=self.a.serial or serial_for(self.a.node_id),
            firmware_revision="1.4.2", hardware_revision="B"))
        self.bas = BatteryService(lambda _c: self.battery)
        self.dev.add_service(self.bas)

    def adv(self, uuids=(), service_data=b""):
        name = self.a.name.encode()[:20]
        fields = [(AD_FLAGS, bytes([0x06])),
                  (AD_APPEARANCE, struct.pack("<H", PROFILES[self.a.profile][1]))]
        if uuids:
            fields.append((AD_UUID16_INCOMPLETE, b"".join(struct.pack("<H", u) for u in uuids)))
        if service_data:
            fields.append((AD_SERVICE_DATA16, service_data))
        data = ad(*fields)
        # The name goes in the advertisement when it fits, else in the scan
        # response (31 bytes each).
        if len(data) + 2 + len(name) <= 31:
            return ad((AD_NAME, name)) + data, b""
        return data, ad((AD_NAME, name))

    # ---- profiles
    def build(self):
        p = self.a.profile
        getattr(self, "build_" + p.replace("-", "_"))()

    def build_watch(self, band=False):
        from bumble.profiles.heart_rate_service import HeartRateService
        from bumble.gatt import Characteristic, Service, CharacteristicValue
        self.add_common("FB-100" if band else "SW-200")
        t0 = time.time()

        def hr(_c):
            bpm = 72 + int(18 * math.sin((time.time() - t0) / 40)) + random.randint(-2, 2)
            return HeartRateService.HeartRateMeasurement(
                heart_rate=bpm, sensor_contact_detected=True,
                energy_expended=int((time.time() - t0) / 10), rr_intervals=None)
        self.hrs = HeartRateService(read_heart_rate_measurement=hr,
                                    body_sensor_location=HeartRateService.BodySensorLocation.WRIST)
        self.dev.add_service(self.hrs)
        self.notify_chars.append((self.hrs.heart_rate_measurement_characteristic,
                                  1.0 if band else 3.0))
        uuids = [0x180D, 0x180F]
        if not band:
            def now(_c):                     # Current Time (Exact Time 256)
                tm = time.localtime()
                return struct.pack("<HBBBBBBBB", tm.tm_year, tm.tm_mon, tm.tm_mday,
                                   tm.tm_hour, tm.tm_min, tm.tm_sec,
                                   tm.tm_wday + 1, 0, 0)
            ct = Characteristic(U(0x2A2B), Characteristic.Properties.READ | Characteristic.Properties.NOTIFY,
                                Characteristic.READABLE, CharacteristicValue(read=now))
            self.dev.add_service(Service(U(0x1805), [ct]))
            self.notify_chars.append((ct, 60.0))
            uuids.append(0x1805)
        self.adv_uuids = uuids

    def build_fitness_band(self):
        self.build_watch(band=True)

    def _hid(self, report_map, model, input_len):
        from bumble.gatt import Characteristic, Descriptor, Service, CharacteristicValue
        P = Characteristic.Properties
        self.add_common(model)
        self.input = Characteristic(U(0x2A4D), P.READ | P.NOTIFY, Characteristic.READABLE, bytes(input_len),
            [Descriptor(U(0x2908), Descriptor.READABLE, bytes([0x01, 0x01]))])   # id 1, input
        chars = [
            Characteristic(U(0x2A4E), P.READ | P.WRITE_WITHOUT_RESPONSE,        # Protocol Mode
                           Characteristic.READABLE | Characteristic.WRITEABLE, bytes([0x01])),
            Characteristic(U(0x2A4A), P.READ, Characteristic.READABLE,          # HID Information
                           bytes([0x11, 0x01, 0x00, 0x02])),
            Characteristic(U(0x2A4C), P.WRITE_WITHOUT_RESPONSE, Characteristic.WRITEABLE,
                           CharacteristicValue(write=lambda _c, _v: None)),   # Control Point
            Characteristic(U(0x2A4B), P.READ, Characteristic.READABLE, report_map),
            self.input,
        ]
        if report_map is KEYBOARD_REPORT_MAP:
            chars.append(Characteristic(                                     # LEDs
                U(0x2A4D), P.READ | P.WRITE | P.WRITE_WITHOUT_RESPONSE,
                Characteristic.READABLE | Characteristic.WRITEABLE, bytes([0]),
                [Descriptor(U(0x2908), Descriptor.READABLE, bytes([0x01, 0x02]))]))
        self.dev.add_service(Service(U(0x1812), chars))
        self.adv_uuids = [0x1812, 0x180F]

    def build_keyboard(self):
        self._hid(KEYBOARD_REPORT_MAP, "KB-300", 8)

    def build_mouse(self):
        self._hid(MOUSE_REPORT_MAP, "MS-310", 4)

    def _ess(self):
        from bumble.gatt import Characteristic, Service, CharacteristicValue
        P = Characteristic.Properties
        self.state.update(temp=self.a.temperature, hum=45.0)
        temp = Characteristic(U(0x2A6E), P.READ | P.NOTIFY, Characteristic.READABLE,
                              CharacteristicValue(read=lambda _c: struct.pack("<h", round(self.state["temp"] * 100))))
        hum = Characteristic(U(0x2A6F), P.READ | P.NOTIFY, Characteristic.READABLE,
                             CharacteristicValue(read=lambda _c: struct.pack("<H", round(self.state["hum"] * 100))))
        self.dev.add_service(Service(U(0x181A), [temp, hum]))
        self.notify_chars += [(temp, 10.0), (hum, 10.0)]

    def build_thermometer(self):
        self.add_common("TH-12")
        self._ess()
        self.adv_uuids = [0x181A]

    def build_door_sensor(self):
        self.add_common("DS-1")
        self.state["open"] = 0
        self.adv_uuids = []

    def build_motion_sensor(self):
        self.add_common("PIR-2")
        self.state["motion"] = 0
        self.adv_uuids = []

    def build_speaker(self):
        from bumble.profiles.vcs import VolumeControlService
        self.add_common("SPK-50")
        self.dev.add_service(VolumeControlService(volume_setting=128))
        self.adv_uuids = [0x1844, 0x180F]

    def build_headphones(self):
        self.add_common("HP-20")
        self.adv_uuids = [0x180F]

    # ---- Classic: A2DP sink (SDP record + AVDTP endpoint)
    def a2dp_sink(self):
        from bumble.a2dp import (A2DP_SBC_CODEC_TYPE, SbcMediaCodecInformation,
                                 make_audio_sink_service_sdp_records)
        from bumble.avdtp import AVDTP_AUDIO_MEDIA_TYPE, Listener, MediaCodecCapabilities
        S = SbcMediaCodecInformation
        caps = MediaCodecCapabilities(
            media_type=AVDTP_AUDIO_MEDIA_TYPE, media_codec_type=A2DP_SBC_CODEC_TYPE,
            media_codec_information=S(
                sampling_frequency=S.SamplingFrequency.SF_48000 | S.SamplingFrequency.SF_44100
                | S.SamplingFrequency.SF_32000 | S.SamplingFrequency.SF_16000,
                channel_mode=S.ChannelMode.MONO | S.ChannelMode.DUAL_CHANNEL
                | S.ChannelMode.STEREO | S.ChannelMode.JOINT_STEREO,
                block_length=S.BlockLength.BL_4 | S.BlockLength.BL_8
                | S.BlockLength.BL_12 | S.BlockLength.BL_16,
                subbands=S.Subbands.S_4 | S.Subbands.S_8,
                allocation_method=S.AllocationMethod.LOUDNESS | S.AllocationMethod.SNR,
                minimum_bitpool_value=2, maximum_bitpool_value=53))
        handle = 0x00010001
        self.dev.sdp_service_records = {handle: make_audio_sink_service_sdp_records(handle)}
        self.audio = {"packets": 0, "bytes": 0, "frames": 0, "since": None}
        self.audio_out = open(self.a.audio_out, "ab", buffering=0) if self.a.audio_out else None

        def on_rtp(packet):
            a = self.audio
            if a["since"] is None:
                a["since"] = time.monotonic()
                log("audio: stream started")
            a["packets"] += 1
            a["bytes"] += len(packet.payload)
            if packet.payload:
                a["frames"] += packet.payload[0] & 0x0F   # SBC frames in this packet
                if self.audio_out:                        # the frames, without
                    self.audio_out.write(packet.payload[1:])  # the media header

        def on_avdtp(server):
            log("A2DP: signalling channel open")
            sink = server.add_sink(caps)
            sink.on("rtp_packet", on_rtp)
            sink.on("configuration", lambda: log("A2DP: configured", sink.configuration))
            sink.on("start", lambda: log("A2DP: start"))
            sink.on("suspend", lambda: log("A2DP: suspend"))
            sink.on("close", lambda: log("A2DP: close"))
        self.avdtp = Listener.for_device(self.dev, version=(1, 3))
        self.avdtp.on("connection", on_avdtp)

    async def reconnect(self):
        """Page the source we were last paired with, as a speaker does when
        it is switched on; the source then opens A2DP itself."""
        from bumble.core import PhysicalTransport
        bonds = [a for a, k in await self.dev.keystore.get_all()
                 if getattr(k, "link_key", None)]
        if not bonds:
            return
        addr = bonds[-1]
        for attempt in range(1, 4):
            try:
                conn = await self.dev.connect(addr, transport=PhysicalTransport.BR_EDR,
                                              timeout=10)
                await conn.authenticate()
                await conn.encrypt()
                log("reconnected to", addr)
                return
            except Exception as e:             # out of range, or forgot us
                log(f"reconnect to {addr} (try {attempt}) failed: {e}")
                await asyncio.sleep(5)

    async def audio_report(self):
        """Log what is being played, every 10 s while audio flows."""
        last = 0
        while True:
            await asyncio.sleep(10)
            a = self.audio
            if a["packets"] != last:
                secs = time.monotonic() - a["since"]
                log(f"audio: {a['packets']} packets, {a['frames']} SBC frames, "
                    f"{a['bytes'] // 1024} KiB in {secs:.0f} s")
                last = a["packets"]

    # ---- BTHome v2 broadcast (sensors): unencrypted, objects in id order
    def bthome(self):
        p = self.a.profile
        if p not in ("thermometer", "door-sensor", "motion-sensor"):
            return b""
        objs = struct.pack("<BB", 0x00, self.packet_id & 0xFF)          # packet id
        objs += struct.pack("<BB", 0x01, self.battery)                 # battery %
        if p == "thermometer":
            objs += struct.pack("<Bh", 0x02, round(self.state["temp"] * 100))
            objs += struct.pack("<BH", 0x03, round(self.state["hum"] * 100))
        elif p == "door-sensor":
            objs += struct.pack("<BB", 0x1A, self.state["open"])       # door
        else:
            objs += struct.pack("<BB", 0x21, self.state["motion"])     # motion
        return struct.pack("<H", BTHOME_UUID) + bytes([0x40]) + objs  # v2, no enc

    # ---- runtime
    async def advertise(self):
        from bumble.hci import OwnAddressType
        data, scan_rsp = self.adv(self.adv_uuids, self.bthome())
        await self.dev.start_advertising(
            own_address_type=OwnAddressType.PUBLIC, auto_restart=True,
            advertising_data=data, scan_response_data=scan_rsp or None,
            advertising_interval_min=self.a.adv_interval,
            advertising_interval_max=self.a.adv_interval)

    async def readvertise(self):
        """New broadcast data (a sensor reading changed)."""
        self.packet_id += 1
        if self.connected:
            return                  # resumes with fresh data on disconnect
        try:
            await self.dev.stop_advertising()
        except Exception:
            pass
        await self.advertise()

    async def notifier(self, char, period):
        while True:
            await asyncio.sleep(period)
            if self.connected:
                try:
                    await self.dev.notify_subscribers(char)
                except Exception as e:   # a link dropped mid-notify
                    log("notify:", e)

    async def drift(self):
        """Readings and battery wander; sensors re-broadcast."""
        p, a = self.a.profile, self.a
        last_batt = time.time()
        while True:
            if p == "door-sensor":
                await asyncio.sleep(random.expovariate(1 / a.interval))
                self.state["open"] ^= 1
                log("door", "open" if self.state["open"] else "closed")
                await self.readvertise()
            elif p == "motion-sensor":
                await asyncio.sleep(random.expovariate(1 / a.interval))
                self.state["motion"] = 1
                log("motion detected")
                await self.readvertise()
                await asyncio.sleep(5)
                self.state["motion"] = 0
                await self.readvertise()
            else:
                await asyncio.sleep(a.interval)
                if p == "thermometer":
                    self.state["temp"] += random.uniform(-0.15, 0.15)
                    self.state["hum"] = min(90, max(20, self.state["hum"] + random.uniform(-0.5, 0.5)))
                    await self.readvertise()
            if time.time() - last_batt > 600 and self.battery > 5:
                self.battery -= 1
                last_batt = time.time()

    async def typist(self):
        """Keyboard: type --type-text into the connected host every
        --type-every seconds, once it has subscribed to input reports."""
        a = self.a
        while True:
            await asyncio.sleep(a.type_every)
            if not self.connected:
                continue
            log("typing", repr(a.type_text))
            for ch in a.type_text.encode().decode("unicode_escape"):
                k = _KEYS.get(ch)
                if not k:
                    continue
                for report in (bytes([k[0], 0, k[1], 0, 0, 0, 0, 0]), bytes(8)):
                    self.input.value = report
                    await self.dev.notify_subscribers(self.input)
                    await asyncio.sleep(0.03)

    async def jiggler(self):
        while True:
            await asyncio.sleep(self.a.interval)
            if not self.connected:
                continue
            for dx, dy in ((20, 0), (0, 20), (-20, 0), (0, -20)):
                self.input.value = struct.pack("<Bbbb", 0, dx, dy, 0)
                await self.dev.notify_subscribers(self.input)
                await asyncio.sleep(0.05)


async def run(args):
    from bumble.device import Device, DeviceConfiguration
    from bumble.hci import Address
    from bumble.profiles.gap import GenericAccessService
    from bumble.pairing import PairingConfig, PairingDelegate
    from bumble.transport import open_transport

    rundir = tempfile.mkdtemp(prefix="vbt-sim-bumble-")
    h4 = os.path.join(rundir, "h4")
    classic = args.profile in CLASSIC_COD and not args.le_only
    cmd = [args.controller, args.socket, "--node-id", args.node_id, "--h4-listen", h4]
    if classic:
        cmd.append("--bredr")
    if args.addr:
        cmd += ["--bdaddr", args.addr]
    log("starting", " ".join(cmd))
    ctl = subprocess.Popen(cmd, stdout=sys.stderr, stderr=sys.stderr)
    try:
        for _ in range(100):
            if os.path.exists(h4) or ctl.poll() is not None:
                break
            await asyncio.sleep(0.05)
        if ctl.poll() is not None:
            log("vbt-controller exited", ctl.returncode)
            return 1
        async with await open_transport(f"unix:{h4}") as t:
            # GAP is added here rather than by Bumble, to carry the profile's
            # appearance (Bumble's own GAP service always says 0, "unknown").
            cfg = DeviceConfiguration(name=args.name, address=Address("C0:00:00:00:00:01"),
                                      le_enabled=True, classic_enabled=classic,
                                      gap_service_enabled=False)
            if classic:
                cfg.class_of_device = CLASSIC_COD[args.profile]
            if args.keystore:
                cfg.keystore = f"JsonKeyStore:{args.keystore}"
            dev = Device.from_config_with_hci(cfg, t.source, t.sink)
            dev.add_service(GenericAccessService(args.name, PROFILES[args.profile][1]))
            sim = Sim(args, dev)
            sim.build()
            if classic:
                sim.a2dp_sink()
            io = PairingDelegate.IoCapability.NO_OUTPUT_NO_INPUT
            dev.pairing_config_factory = lambda _c: PairingConfig(
                sc=True, mitm=False, bonding=True, delegate=PairingDelegate(io_capability=io),
                identity_address_type=PairingConfig.AddressType.PUBLIC)

            def on_conn(conn):
                sim.connected += 1
                log("connected", conn.peer_address)

                def on_disc(reason):
                    sim.connected -= 1
                    log("disconnected", conn.peer_address, "reason", reason)
                conn.on("disconnection", on_disc)
                conn.on("pairing", lambda keys: log("paired with", conn.peer_address))
                conn.on("pairing_failure", lambda r: log("pairing failed", r))
            dev.on("connection", on_conn)

            await dev.power_on()
            await sim.advertise()
            if classic:
                await dev.set_discoverable(True)
                await dev.set_connectable(True)
            log(f"{args.profile} '{args.name}' advertising as {dev.public_address} "
                f"(node {args.node_id}){'; Classic discoverable' if classic else ''}")

            tasks = [asyncio.create_task(sim.drift())]
            tasks += [asyncio.create_task(sim.notifier(c, p)) for c, p in sim.notify_chars]
            if args.profile == "keyboard" and args.type_text:
                tasks.append(asyncio.create_task(sim.typist()))
            if args.profile == "mouse" and args.jiggle:
                tasks.append(asyncio.create_task(sim.jiggler()))
            if classic:
                tasks.append(asyncio.create_task(sim.audio_report()))
                if args.keystore and not args.no_reconnect:
                    tasks.append(asyncio.create_task(sim.reconnect()))

            stop = asyncio.Event()
            signalled = []
            loop = asyncio.get_running_loop()

            def on_signal():
                signalled.append(True)
                stop.set()
            for s in (signal.SIGTERM, signal.SIGINT):
                loop.add_signal_handler(s, on_signal)

            async def watch_ctl():
                while ctl.poll() is None:
                    await asyncio.sleep(0.5)
                log("vbt-controller exited", ctl.returncode)
                stop.set()
            tasks.append(asyncio.create_task(watch_ctl()))
            await stop.wait()
            for tk in tasks:
                tk.cancel()
            # A stop by signal is a clean exit, even though systemd's
            # SIGTERM reached the controller child too (it is in our cgroup).
            # Only the controller dying on its own is a failure, so the
            # unit restarts the pair.
            return 0 if signalled or ctl.poll() is None else 1
    finally:
        if ctl.poll() is None:
            ctl.terminate()
            try:
                ctl.wait(3)
            except subprocess.TimeoutExpired:
                ctl.kill()
        shutil.rmtree(rundir, ignore_errors=True)


def build_parser():
    ap = argparse.ArgumentParser(
        prog="vbt-sim-bumble",
        description="Everyday Bluetooth device (watch, keyboard, mouse, sensor, "
                    "speaker, headphones) on the vbt medium, played by Bumble")
    ap.add_argument("socket", help="path to the vbt-medium data socket")
    ap.add_argument("--profile", choices=list(PROFILES), default="watch",
                    help="; ".join(f"{k}: {v[2]}" for k, v in PROFILES.items()))
    ap.add_argument("--name", help="advertised name (default: the profile's)")
    ap.add_argument("--addr", help="public device address (default: derived from the node id)")
    ap.add_argument("--node-id", default="bumble", help="hub node identity")
    ap.add_argument("--manufacturer", default="Nyxus Labs",
                    help="Device Information manufacturer name")
    ap.add_argument("--serial", help="Device Information serial number")
    ap.add_argument("--battery", type=int, default=87, help="starting battery level %%")
    ap.add_argument("--interval", type=float, default=30.0,
                    help="sensors: seconds between readings / mean seconds between "
                         "door or motion events; mouse: seconds between jiggles")
    ap.add_argument("--temperature", type=float, default=21.5,
                    help="thermometer: starting temperature in °C")
    ap.add_argument("--type-text", default="",
                    help="keyboard: text to type into the connected host (\\n = Enter)")
    ap.add_argument("--type-every", type=float, default=60.0,
                    help="keyboard: seconds between typing --type-text")
    ap.add_argument("--jiggle", action="store_true", help="mouse: move the pointer now and then")
    ap.add_argument("--keystore", metavar="FILE",
                    help="keep bonds (link keys) in FILE so they survive restarts "
                         "(default: $STATE_DIRECTORY/bt-keys.json under systemd, "
                         "else in memory: a restarted device has forgotten its "
                         "pairings, as a reset one would)")
    ap.add_argument("--no-reconnect", action="store_true",
                    help="speaker / headphones: don't reconnect to the last paired "
                         "source on start (with --keystore they do, like real ones)")
    ap.add_argument("--audio-out", metavar="FILE",
                    help="speaker / headphones: append the SBC audio played to FILE "
                         "(plays in VLC / ffmpeg)")
    ap.add_argument("--le-only", action="store_true",
                    help="speaker / headphones: LE only, no Classic (A2DP) side")
    ap.add_argument("--adv-interval", type=float, default=200.0,
                    help="advertising interval in ms")
    ap.add_argument("--controller", default="vbt-controller",
                    help="vbt-controller binary (default: from PATH)")
    ap.add_argument("-v", "--verbose", action="store_true", help="Bumble debug logging")
    ap.add_argument("--dump-config", action="store_true",
                    help="print the Nyxus parameter descriptor and exit")
    return ap


_DESCRIPTOR_SKIP = {"help", "dump_config", "controller"}


def dump_config(parser):
    params = []
    for a in parser._actions:
        if isinstance(a, argparse._HelpAction) or a.dest in _DESCRIPTOR_SKIP:
            continue
        if isinstance(a, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
            ptype = "bool"
        elif a.type is int:
            ptype = "int"
        elif a.type is float:
            ptype = "float"
        else:
            ptype = "str"
        params.append({
            "name": a.dest, "flags": list(a.option_strings),
            "positional": not a.option_strings, "type": ptype,
            "required": bool(a.required) or not a.option_strings,
            "default": a.default, "choices": list(a.choices) if a.choices else None,
            "help": (a.help or "").replace("%%", "%"), "metavar": None,
        })
    return json.dumps({
        "device_type": "bt-device", "binary": "vbt-sim-bumble",
        "description": parser.description, "params": params,
        "extras": {"profiles": {k: {"name": v[0], "appearance": v[1], "blurb": v[2]}
                                for k, v in PROFILES.items()}},
        "constraints": [],
    }, indent=2)


def main():
    parser = build_parser()
    if "--dump-config" in sys.argv[1:]:
        print(dump_config(parser))
        return 0
    args = parser.parse_args()
    args.name = args.name or PROFILES[args.profile][0]
    # Under systemd with StateDirectory= (Nyxus' nyxus-sim@ units), bonds
    # live in the unit's state directory unless --keystore says otherwise.
    state = os.environ.get("STATE_DIRECTORY", "").split(":")[0]
    if not args.keystore and state:
        args.keystore = os.path.join(state, "bt-keys.json")
    if args.keystore:
        os.makedirs(os.path.dirname(os.path.abspath(args.keystore)), exist_ok=True)
    if shutil.which(args.controller) is None and not os.path.exists(args.controller):
        log(f"cannot find {args.controller}")
        return 1
    import logging
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING)
    try:
        import bumble  # noqa: F401
    except ImportError:
        log("python3-bumble is not installed (see qemu-vbt packaging/bumble)")
        return 1
    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())

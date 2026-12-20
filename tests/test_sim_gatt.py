#!/usr/bin/env python3
"""
GATT discovery against scripts/sim_peripheral.py's ATT server, in the order
BlueZ runs it. BlueZ abandons discovery on any error other than Attribute
Not Found, so the "no secondary services" answer is part of the contract.
"""
import importlib.util
import struct
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "sim_peripheral.py"
spec = importlib.util.spec_from_file_location("sim_peripheral", SCRIPT)
sp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sp)


def req(op, *fields):
    return bytes([op]) + b"".join(struct.pack("<H", f) for f in fields)


class Discovery(unittest.TestCase):
    def setUp(self):
        self.db = sp.GattDB("Sensor", 0x180F)

    def ask(self, *a):
        return sp.build_att_response(req(*a), self.db)

    def test_bluez_discovery_sequence(self):
        # Primary services.
        r = self.ask(sp.ATT_READ_BY_GROUP_REQ, 0x0001, 0xFFFF, 0x2800)
        self.assertEqual(r[0], sp.ATT_READ_BY_GROUP_RSP)
        each = r[1]
        services = [struct.unpack("<HHH", r[2 + i:2 + i + each])
                    for i in range(0, len(r) - 2, each)]
        self.assertEqual([s[2] for s in services], [0x1800, 0x180F])
        # Past the last service: Attribute Not Found.
        r = self.ask(sp.ATT_READ_BY_GROUP_REQ, services[-1][1] + 1, 0xFFFF, 0x2800)
        self.assertEqual((r[0], r[4]), (sp.ATT_ERROR, sp.ERR_ATTR_NOT_FOUND))
        # Secondary services: none, which must read as Attribute Not Found.
        r = self.ask(sp.ATT_READ_BY_GROUP_REQ, 0x0001, 0xFFFF, 0x2801)
        self.assertEqual((r[0], r[4]), (sp.ATT_ERROR, sp.ERR_ATTR_NOT_FOUND))
        # Characteristics in each service, then read each value.
        values = {}
        for start, end, _ in services:
            r = self.ask(sp.ATT_READ_BY_TYPE_REQ, start, end, 0x2803)
            self.assertEqual(r[0], sp.ATT_READ_BY_TYPE_RSP)
            each = r[1]
            for i in range(2, len(r), each):
                _h, _props, vh, uuid = struct.unpack("<HBHH", r[i:i + 7])
                v = self.ask(sp.ATT_READ_REQ, vh)
                self.assertEqual(v[0], sp.ATT_READ_RSP)
                values[uuid] = v[1:]
        self.assertEqual(values, {0x2A00: b"Sensor", 0x2A19: bytes([100])})

    def test_unknown_group_type(self):
        r = self.ask(sp.ATT_READ_BY_GROUP_REQ, 0x0001, 0xFFFF, 0x2803)
        self.assertEqual((r[0], r[4]), (sp.ATT_ERROR, sp.ERR_UNSUPP_GROUP_TYPE))


if __name__ == "__main__":
    unittest.main()

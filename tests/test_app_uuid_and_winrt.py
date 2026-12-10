"""
Tests for the foreground app UUID cue (st_phone_state.track_app_uuids) and the
Windows per-packet fix (st_winrt.single_packet). Every packet is synthetic.

    python3 -m unittest discover -s tests
"""
import os
import sys
import unittest
from collections import namedtuple
from datetime import datetime, timedelta
from typing import NamedTuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import st_phone_state as phone     # noqa: E402
import st_winrt                    # noqa: E402

SPOTIFY = "3E1D50CD-7E3E-427D-8E1C-B78AA87FE624"
OTHER = "A1B2C3D4-0000-4000-8000-000000000001"
NAMES = {SPOTIFY: "Spotify"}


class AppUuidTests(unittest.TestCase):
    def run_packets(self, packets):
        dev, events = {}, []
        for t, uuids in packets:
            txt = phone.track_app_uuids(dev, uuids, t, NAMES)
            if txt:
                events.append((t, txt))
        return dev, events

    def test_interleaved_packets_do_not_flap(self):
        # UUID packets interleaved with UUID-less Nearby Info packets, 20 s.
        pkts = [(i * 0.5, [SPOTIFY] if i % 2 else []) for i in range(40)]
        dev, events = self.run_packets(pkts)
        # One event when Spotify first shows up, then nothing while it stays.
        self.assertEqual(events, [(0.5, "app on screen -> Spotify")])
        self.assertEqual(dev["_app_switches"], 1)

    def test_leave_return_and_unknown(self):
        pkts = [(i * 0.5, [SPOTIFY] if i % 2 else []) for i in range(20)]          # 0-10 s on screen
        pkts += [(10 + i * 0.5, []) for i in range(20)]                             # closed 10-20 s
        pkts += [(20 + i * 0.5, [SPOTIFY] if i % 2 else []) for i in range(10)]     # back 20-25 s
        pkts += [(25 + i * 0.5, [OTHER] if i % 2 else []) for i in range(30)]       # other app 25-40 s
        dev, events = self.run_packets(pkts)
        texts = [txt for _, txt in events]
        self.assertEqual(texts, ["app on screen -> Spotify",
                                 "app left screen",
                                 "app on screen -> Spotify",
                                 "app on screen -> UNKNOWN APP (A1B2C3D4)"])
        left_at = events[1][0]
        self.assertTrue(15.5 <= left_at <= 16.5, left_at)      # last UUID at 9.5 s + 6 s hold
        # on, left, back, other added, then Spotify dropping out silently
        self.assertEqual(dev["_app_switches"], 5)


# --- fake Bleak WinRT platform data ------------------------------------------

M = namedtuple("M", "company_id data")
Adv = namedtuple("Adv", "manufacturer_data service_uuids local_name")
Ev = namedtuple("Ev", "timestamp advertisement")
RawAdvData = namedtuple("RawAdvData", "adv scan")


class FakeAdvertisementData(NamedTuple):
    manufacturer_data: dict
    service_uuids: list
    platform_data: tuple
    local_name: str = None


T0 = datetime(2026, 12, 10, 15, 0, 0)
NEARBY = bytes.fromhex("10063B1EAABBCCCE")                       # Nearby Info (advert)
OVERFLOW = bytes.fromhex("01" + "00" * 12 + "80000000")          # overflow area (scan response)


def merged(adv_ev, scan_ev):
    """What Bleak hands over: scan response overwrites the advert by company ID."""
    mfg, uuids, name = {}, [], None
    for ev in (adv_ev, scan_ev):
        if ev is None:
            continue
        for m in ev.advertisement.manufacturer_data:
            mfg[m.company_id] = m.data
        uuids += ev.advertisement.service_uuids
        name = ev.advertisement.local_name or name
    return FakeAdvertisementData(mfg, uuids, ("sender", RawAdvData(adv_ev, scan_ev)), name)


class WinrtSinglePacketTests(unittest.TestCase):
    def setUp(self):
        self.adv_ev = Ev(T0, Adv([M(0x004C, NEARBY)], [], ""))
        self.scan_ev = Ev(T0 + timedelta(milliseconds=5), Adv([M(0x004C, OVERFLOW)], [SPOTIFY], "4"))

    def test_bleak_merge_loses_nearby_info(self):
        self.assertEqual(merged(self.adv_ev, self.scan_ev).manufacturer_data[0x004C], OVERFLOW)

    def test_newest_advert_restores_nearby_info(self):
        adv_ev = self.adv_ev._replace(timestamp=T0 + timedelta(seconds=1))
        out = st_winrt.single_packet(merged(adv_ev, self.scan_ev))
        self.assertEqual(out.manufacturer_data[0x004C], NEARBY)
        self.assertEqual(out.service_uuids, [])
        self.assertIsNone(out.local_name)          # the name came with the scan response only

    def test_newest_scan_response_keeps_app_uuid(self):
        out = st_winrt.single_packet(merged(self.adv_ev, self.scan_ev))
        self.assertEqual(out.manufacturer_data[0x004C], OVERFLOW)
        self.assertEqual(out.service_uuids, [SPOTIFY])
        self.assertEqual(out.local_name, "4")

    def test_untouched_when_nothing_was_overwritten(self):
        scan_ev = Ev(T0, Adv([M(0x0006, b"\x01")], [], ""))
        adv = merged(self.adv_ev, scan_ev)
        self.assertIs(st_winrt.single_packet(adv), adv)

    def test_untouched_without_a_pair_or_on_other_platforms(self):
        only_adv = merged(self.adv_ev, None)
        self.assertIs(st_winrt.single_packet(only_adv), only_adv)
        mac = FakeAdvertisementData({}, [], ("peripheral", {}, -50))           # macOS: 3-tuple
        self.assertIs(st_winrt.single_packet(mac), mac)
        linux = FakeAdvertisementData({}, [], ("/org/bluez/hci0/dev_x", {}))   # BlueZ: path, props
        self.assertIs(st_winrt.single_packet(linux), linux)


if __name__ == "__main__":
    unittest.main()

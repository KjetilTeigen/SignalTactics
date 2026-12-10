"""
Tests for the learned iPhone lock state (st_phone_state) and the Apple
foreground-app rule it relies on. Every packet here is synthetic.

    python3 -m unittest discover -s tests
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import st_phone_state as phone           # noqa: E402
import decoders.registry as registry     # noqa: E402
import decoders.passive                  # noqa: E402,F401  (registers the decoders)

SPOTIFY = "3E1D50CD-7E3E-427D-8E1C-B78AA87FE624"
ADDR = "TEST-PHONE"
OVERFLOW = "004C:01" + "00" * 15 + "40"
NI = "NEARBY INFO RAW: STATUS {:02X} FLAGS 1C TAG {}"
HANDOFF = "HANDOFF: SEQ 0x00B9, CLIPBOARD COPY NO"
FOREGROUND = "APP IN FOREGROUND: SPOTIFY (PHONE UNLOCKED)"


def decode(mfg_hex, uuids, uuids_cached=False):
    ctx = {"addr": ADDR, "name": "", "vendor": "", "mfg_hex": mfg_hex, "svc_data_hex": "",
           "uuid_names": "", "service_uuids": list(uuids), "uuids_cached": uuids_cached,
           "service_count": len(uuids), "ble_class": "", "icon": "", "detected_type": "",
           "intel": []}
    registry.run_passive(ctx)
    return ctx["intel"]


def lock_tags(tags):
    return [t for t in tags if t.startswith("PHONE:")]


class LockStateTests(unittest.TestCase):
    def setUp(self):
        phone.reset()

    def learn(self, status, tag, t=10.0):
        phone.apply_lock_state(ADDR, [NI.format(status, tag), HANDOFF], t)
        phone.apply_lock_state(ADDR, [FOREGROUND], t + 0.5)

    def test_learns_and_reads(self):
        self.learn(0x33, "AABBCC")
        self.assertEqual(lock_tags(phone.apply_lock_state(ADDR, [NI.format(0x3B, "AABBCC")], 20.0)),
                         ["PHONE: LOCKED"])
        self.assertEqual(lock_tags(phone.apply_lock_state(ADDR, [NI.format(0x33, "AABBCC")], 21.0)),
                         ["PHONE: UNLOCKED"])

    def test_no_label_before_learning(self):
        self.assertEqual(lock_tags(phone.apply_lock_state(ADDR, [NI.format(0x3B, "AABBCC")], 1.0)), [])

    def test_new_key_period_gives_no_label(self):
        self.learn(0x33, "AABBCC")
        self.assertEqual(lock_tags(phone.apply_lock_state(ADDR, [NI.format(0x3B, "DDEEFF")], 30.0)), [])

    def test_learning_needs_a_recent_handoff_burst(self):
        phone.apply_lock_state(ADDR, [NI.format(0x33, "AABBCC")], 10.0)          # no Handoff
        phone.apply_lock_state(ADDR, [FOREGROUND], 10.5)
        phone.apply_lock_state(ADDR, [NI.format(0x33, "AABBCC"), HANDOFF], 20.0)
        phone.apply_lock_state(ADDR, [FOREGROUND], 30.0)                          # 10 s later
        self.assertNotIn(ADDR, phone.LOCK_CAL)

    def test_foreground_never_gives_both_labels(self):
        phone.LOCK_CAL[ADDR] = ("AABBCC", 0x00)
        tags = phone.apply_lock_state(ADDR, [NI.format(0x3B, "AABBCC"), FOREGROUND], 5.0)
        self.assertEqual(lock_tags(tags), ["PHONE: UNLOCKED"])


class ShownStateTests(unittest.TestCase):
    """The lock / mobile-data reading stays on the row between Nearby Info packets."""
    def shown(self, dev, tags):
        return dict(phone.update_shown_states(dev, tags))

    def test_kept_across_packets_without_nearby_info(self):
        dev = {}
        self.shown(dev, [NI.format(0x3B, "AABBCC"), "PHONE: LOCKED", "MOBILE DATA: OFF"])
        for _ in range(50):                                   # overflow-only packets
            out = self.shown(dev, ["APPLE: OVERFLOW AREA", "OVERFLOW AREA (BACKGROUND APPS): BIT 96"])
        self.assertEqual(out, {"PHONE": "PHONE: LOCKED", "MOBILE DATA": "MOBILE DATA: OFF"})

    def test_foreground_app_means_unlocked(self):
        dev = {}
        self.shown(dev, [NI.format(0x3B, "AABBCC"), "PHONE: LOCKED"])
        self.assertEqual(self.shown(dev, [FOREGROUND])["PHONE"], "PHONE: UNLOCKED")

    def test_uncalibrated_nearby_info_clears_lock(self):
        dev = {}
        self.shown(dev, [NI.format(0x3B, "AABBCC"), "PHONE: LOCKED"])
        self.assertEqual(self.shown(dev, [NI.format(0x3B, "DDEEFF")])["PHONE"], "")   # new key period

    def test_handoff_keeps_mobile_data(self):
        dev = {}
        self.shown(dev, [NI.format(0x33, "AABBCC"), "MOBILE DATA: ON"])
        self.assertEqual(self.shown(dev, [NI.format(0x33, "AABBCC"), HANDOFF])["MOBILE DATA"], "MOBILE DATA: ON")
        self.assertEqual(self.shown(dev, [NI.format(0x33, "AABBCC")])["MOBILE DATA"], "")


class AppNameTests(unittest.TestCase):
    def test_name_with_app_uuid_is_the_apps(self):
        dev = {}
        phone.note_app_name(dev, True, [SPOTIFY], "4")
        self.assertTrue(phone.is_app_name(dev, "4"))
        self.assertFalse(phone.is_app_name(dev, "Kitchen iPad"))

    def test_device_name_also_on_app_packets_is_kept(self):
        dev = {}
        phone.note_app_name(dev, True, [SPOTIFY], "Demo phone")
        phone.note_app_name(dev, True, [], "Demo phone")
        self.assertFalse(phone.is_app_name(dev, "Demo phone"))

    def test_name_without_app_uuid_or_apple_data_is_kept(self):
        dev = {}
        phone.note_app_name(dev, True, [], "My iPhone")
        phone.note_app_name(dev, False, [SPOTIFY], "Speaker")
        self.assertFalse(phone.is_app_name(dev, "My iPhone"))
        self.assertFalse(phone.is_app_name(dev, "Speaker"))


class NearbyHashLinkTests(unittest.TestCase):
    def setUp(self):
        phone.reset()

    def test_second_address_with_same_hash_is_linked(self):
        seen = {"AA:00:00:00:00:01": 100.0}
        tags = ["NEARBY ADV HASH: 0A1B2C3D"]
        self.assertIsNone(phone.link_nearby_hash("AA:00:00:00:00:01", tags, 100.0, seen.get))
        self.assertEqual(phone.link_nearby_hash("AA:00:00:00:00:02", tags, 160.0, seen.get),
                         "SAME NEARBY HASH AS AA:00:00:00:00:01")
        self.assertIsNone(phone.link_nearby_hash("AA:00:00:00:00:01", tags, 161.0, seen.get))

    def test_gone_owner_hands_the_hash_over(self):
        tags = ["NEARBY ADV HASH: 0A1B2C3D"]
        phone.link_nearby_hash("AA:00:00:00:00:01", tags, 100.0, {}.get)
        self.assertIsNone(phone.link_nearby_hash("AA:00:00:00:00:02", tags, 2000.0, {"AA:00:00:00:00:01": 100.0}.get))
        self.assertIsNone(phone.link_nearby_hash("AA:00:00:00:00:03", ["NEARBY V2: 1 SLOT(S)"], 2000.0, {}.get))


class AirPlayHandOverTests(unittest.TestCase):
    TAGS = ["AIRPLAY TARGET: 192.168.1.2:7000"]

    def setUp(self):
        phone.reset()

    def link(self, addr, now, first, last):
        return phone.link_airplay_successor(addr, self.TAGS, now, first.get, last.get)

    def test_new_address_after_old_went_quiet_is_the_same_receiver(self):
        first = {"OLD": 0.0, "NEW": 300.0}
        last = {"OLD": 100.0, "NEW": 300.0}
        self.assertIsNone(self.link("OLD", 100.0, first, last))
        self.assertEqual(self.link("NEW", 300.0, first, last), "OLD")
        self.assertIsNone(self.link("NEW", 301.0, first, last))

    def test_two_receivers_sending_at_once_are_not_linked(self):
        first = {"A": 0.0, "B": 50.0}
        last = {"A": 100.0, "B": 100.0}
        self.assertIsNone(self.link("A", 100.0, first, last))
        self.assertIsNone(self.link("B", 100.0, first, last))

    def test_address_without_port_is_not_a_key(self):
        self.assertIsNone(phone.link_airplay_successor(
            "X", ["AIRPLAY TARGET: 192.168.1.2"], 0.0, {}.get, {}.get))


class ForegroundRuleTests(unittest.TestCase):
    def test_per_packet_uuid_means_foreground(self):
        self.assertIn(FOREGROUND, decode(OVERFLOW, [SPOTIFY]))

    def test_cached_uuids_never_mean_foreground(self):
        self.assertFalse(any(t.startswith("APP IN FOREGROUND") for t in decode(OVERFLOW, [SPOTIFY], True)))

    def test_no_overflow_no_foreground(self):
        self.assertFalse(any(t.startswith("APP IN FOREGROUND")
                             for t in decode("004C:10053B1CDA0DE0", [SPOTIFY])))


if __name__ == "__main__":
    unittest.main()

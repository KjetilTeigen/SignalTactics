"""
Labels that must not overclaim: Apple message types, the Nearby Info short
form, and the all-zero address. Every packet here is synthetic.

    python3 -m unittest discover -s tests
"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import decoders.passive as passive                   # noqa: E402
from decoders.apple_continuity import tlvs, describe, tx_power_hint   # noqa: E402
from st_vendor import get_vendor, ANONYMOUS          # noqa: E402


class Dev:
    def __init__(self, addr):
        self.address, self.name, self.details = addr, None, {}


class Adv:
    def __init__(self, apple_hex):
        self.manufacturer_data = {0x004C: bytes.fromhex(apple_hex)}
        self.service_data, self.service_uuids = {}, []
        self.local_name, self.rssi, self.tx_power, self.platform_data = None, -60, None, ()


class SonyAdv(Adv):
    def __init__(self, sony_hex):
        super().__init__("")
        self.manufacturer_data = {0x012D: bytes.fromhex(sony_hex)}


def decode_tags(apple_hex):
    return [tag for t, body in tlvs(apple_hex) for tag in describe(t, body)]


def decode(apple_hex, addr="5A:00:00:00:00:01"):
    info = passive.safe_decode(Dev(addr), Adv(apple_hex), addr, {})
    return info["detected_type"], set(info["intel_tags"])


class AppleTypeTests(unittest.TestCase):
    def test_0x16_is_not_nearby_action(self):
        dtype, tags = decode("160800E88EDC09FE469C")
        self.assertNotIn("ACTIVE: NEARBY ACTION", tags)
        self.assertIn("APPLE: TYPE 0x16 (UNDOCUMENTED)", tags)
        self.assertEqual(dtype, "Apple Device")

    def test_0x0f_is_nearby_action(self):
        dtype, tags = decode("0F05C0330000")
        self.assertIn("ACTIVE: NEARBY ACTION", tags)
        self.assertNotIn("Apple FindMy Network", dtype)

    def test_short_nearby_info_is_not_airpods_and_claims_no_wifi(self):
        dtype, tags = decode("10020300")
        self.assertEqual(dtype, "Apple Device")
        self.assertFalse(any(t.startswith(("WI-FI", "MOBILE", "ACTIVE: AIRPODS")) for t in tags), tags)


class NearbyInfoExtraTests(unittest.TestCase):
    def test_extra_bytes_shown_raw(self):
        tags = decode_tags("1007341FB5C224CE08")
        self.assertIn("NEARBY INFO RAW: STATUS 34 FLAGS 1F TAG B5C224 EXTRA CE08", tags)
        self.assertIn("WI-FI: ON", tags)
        self.assertIn("MOBILE DATA: ON", tags)

    def test_no_extra_without_optional_flags(self):
        self.assertIn("NEARBY INFO RAW: STATUS 33 FLAGS 1C TAG DA0DE0", decode_tags("1005331CDA0DE0"))


class SonyTests(unittest.TestCase):
    def test_playstation_signature(self):
        info = passive.safe_decode(Dev("52:00:00:00:00:01"), SonyAdv("02000110" + "AB" * 22), "52:00:00:00:00:01", {})
        self.assertEqual(info["detected_type"], "Sony PlayStation (PS5 / DualSense)")
        self.assertIn("PLAYSTATION RAW: HDR 02000110 LEN 26", info["intel_tags"])

    def test_other_sony_payload_stays_generic(self):
        info = passive.safe_decode(Dev("52:00:00:00:00:02"), SonyAdv("0400011022"), "52:00:00:00:00:02", {})
        self.assertEqual(info["detected_type"], "Sony Device")


class TxPowerHintTests(unittest.TestCase):
    def test_known_and_unknown_values(self):
        self.assertEqual(tx_power_hint("17"), "TX POWER 17 DBM: SAME AS IPAD PRO (M2)")
        self.assertEqual(tx_power_hint(7), "TX POWER 7 DBM: SAME AS IPHONE 16 PRO MAX")
        self.assertIsNone(tx_power_hint("12"))
        self.assertIsNone(tx_power_hint("N/A"))


class AddressTests(unittest.TestCase):
    def test_all_zero_address_is_anonymous(self):
        self.assertEqual(get_vendor("00:00:00:00:00:00"), ANONYMOUS)
        self.assertNotEqual(get_vendor("00:00:00:00:00:01"), ANONYMOUS)


if __name__ == "__main__":
    unittest.main()

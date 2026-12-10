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
from decoders.apple_continuity import tlvs, describe, model_family, gatt_identity, airplay_identity, family_hint
import st_classic   # noqa: E402   # noqa: E402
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


class AirPlayStateTests(unittest.TestCase):
    def tags(self, hexstr):
        return [tag for t, body in tlvs(hexstr) for tag in describe(t, body)]

    def test_full_form_is_ready_with_address_and_port(self):
        tags = self.tags("09081321C0A801021B58160800112233445566")
        self.assertIn("AIRPLAY TARGET: 192.168.1.2:7000", tags)
        self.assertIn("STATUS: AIRPLAY READY", tags)
        self.assertIn("AIRPLAY RAW: FLAGS 13 SEED 21 LEN 8", tags)

    def test_one_byte_form_is_off_network(self):
        tags = self.tags("090180160800112233445566")
        self.assertIn("STATUS: OFF NETWORK", tags)
        self.assertFalse(any(t.startswith("AIRPLAY TARGET:") for t in tags))

    def test_type_16_alone_claims_no_state(self):
        self.assertFalse(any(t.startswith("STATUS:") for t in self.tags("160800112233445566")))


class FamilyHintTests(unittest.TestCase):
    def test_families_from_decoded_states(self):
        self.assertEqual(family_hint(["WI-FI: ON", "MOBILE DATA: ON"]), "iPhone")
        self.assertEqual(family_hint(["PHONE: LOCKED"]), "iPhone / iPad")
        self.assertEqual(family_hint(["APP IN FOREGROUND: SPOTIFY (PHONE UNLOCKED)"]), "iPhone / iPad")
        self.assertEqual(family_hint(["AIRPLAY RAW: FLAGS 13 SEED 21 LEN 8"]), "Mac / Apple TV")
        self.assertIsNone(family_hint(["AIRPLAY RAW: FLAGS 02 SEED 09 LEN 6"]))
        self.assertIsNone(family_hint(["MOBILE DATA: ON", "STATUS: ON WRIST / UNLOCKED"]))
        self.assertIsNone(family_hint(["WI-FI: ON", "MOBILE DATA: OFF"]))

    def test_mac_from_flag_0x01_without_cellular(self):
        self.assertEqual(family_hint(["NEARBY INFO RAW: STATUS 0E FLAGS 1D TAG 000000 EXTRA 38"]), "Mac")
        self.assertEqual(family_hint(["NEARBY INFO RAW: STATUS 08 FLAGS 1D TAG 000000 EXTRA 78"]), "Mac")
        self.assertIsNone(family_hint(["NEARBY INFO RAW: STATUS 0D FLAGS 1C TAG 000000"]))       # iPad
        self.assertIsNone(family_hint(["NEARBY INFO RAW: STATUS 03 FLAGS 14 TAG 000000"]))       # Apple TV
        self.assertEqual(family_hint(["NEARBY INFO RAW: STATUS 7F FLAGS 1D TAG 000000 EXTRA 18"]), "iPhone")

    def test_status_bits_0x30_mean_iphone(self):
        for status in ("3B", "33", "3E", "30", "7F"):          # iPhones
            self.assertEqual(family_hint([f"NEARBY INFO RAW: STATUS {status} FLAGS 1C TAG 000000"]), "iPhone")
        for status in ("06", "4E", "42", "0D", "0E", "08", "03"):   # iPad, Mac, Apple TV
            self.assertIsNone(family_hint([f"NEARBY INFO RAW: STATUS {status} FLAGS 1C TAG 000000"]))


class GattIdentityTests(unittest.TestCase):
    def test_model_identifier_names_the_family(self):
        self.assertEqual(model_family("iPad14,1"), "iPad")
        self.assertEqual(model_family("iPhone15,2"), "iPhone")
        self.assertEqual(model_family("AppleTV11,1"), "Apple TV")
        self.assertEqual(model_family("Mac14,2"), "Mac")
        self.assertIsNone(model_family("Galaxy S24"))
        self.assertIsNone(model_family(""))

    def test_identity_uses_gap_name_or_family(self):
        self.assertEqual(gatt_identity({"Model Number": "AppleTV11,1", "Device Name": "Apple TV"}),
                         ("Apple TV", "Apple TV"))
        self.assertEqual(gatt_identity({"Model Number": "iPhone15,2", "Device Name": "Demo phone"}),
                         ("iPhone", "Demo phone"))
        self.assertEqual(gatt_identity({"Model Number": "iPad14,1"}), ("iPad", "iPad"))
        self.assertIsNone(gatt_identity({"Device Name": "iPad"}))

    def test_airplay_target_named_only_by_its_own_classic_class(self):
        stb = st_classic.classic_tags(0x000424)      # Audio/Video, minor 9: Set-top Box
        self.assertIn("CLASSIC CLASS: Set-top Box", stb)
        self.assertEqual(airplay_identity(["ACTIVE: AIRPLAY TARGET"] + stb), "Apple TV")
        self.assertIsNone(airplay_identity(["ACTIVE: AIRPLAY TARGET", "BT CLASSIC"]))
        self.assertIsNone(airplay_identity(stb))
        self.assertIsNone(airplay_identity(["ACTIVE: AIRPLAY TARGET", "CLASSIC CLASS: Loudspeaker"]))


class AddressTests(unittest.TestCase):
    def test_all_zero_address_is_anonymous(self):
        self.assertEqual(get_vendor("00:00:00:00:00:00"), ANONYMOUS)
        self.assertNotEqual(get_vendor("00:00:00:00:00:01"), ANONYMOUS)


if __name__ == "__main__":
    unittest.main()

"""
Apple Continuity (company ID 0x004C) manufacturer-data parser.

The payload is a run of TLVs: type (1 byte), length (1 byte), body. One
advertisement often carries several (e.g. AirPlay Target followed by type
0x16). Message types and layouts follow the furiousMAC "continuity"
reverse-engineering project (github.com/furiousMAC/continuity) and the
papers it is based on (Martin et al. 2019, Celosia and Cunche 2020).
Only clear-text fields are decoded; encrypted parts stay opaque.

Credits
  Message types and base layouts: furiousMAC "continuity" project
  (Martin et al. 2019) and Celosia and Cunche 2020.

  Found or corrected in SignalTactics, verified on iOS 27.3.1 with marked
  recordings. Contributed by: @KjetilTeigen (TeigenRF)
    - Nearby Action 0x33: Share sheet / AirDrop ready
    - Nearby Info data flag 0x02: mobile data on; data flags 0x01 and 0x02
      each add one byte after the 3-byte tag
    - Nearby Info status bit 0x08: lock state, whose meaning flips with each
      key rotation and is learned per phone (st_phone_state.py)
    - An app's 128-bit service UUID next to the overflow area means that app
      is on screen (Spotify identified); overflow bits never name an app
    - Handoff sequence number: little endian, steps on app switches, lock
      and unlock
    - Find My short form: the second byte holds key bits, not a device class
    - Deep Interrogate: iPhone, iPad and Apple TV answer the standard GATT
      Device Information Model Number (iPhone15,2, iPad14,1, AppleTV11,1)
      without pairing, which names the device family with certainty
    - AirPlay Target: the 8-byte form (flags 0x13, port 7000, followed by
      type 0x16) is sent by both an Apple TV and a MacBook Pro, so the
      message alone does not tell them apart; a 6-byte form (flags 0x02,
      no port) exists too
    - AirPlay Target state: on leaving the network (Wi-Fi off) a 1-byte
      0x09 (flags 0x80, no address) is sent for a few seconds, then 0x09
      stops while 0x16 continues; on return the full form comes back with
      the seed raised by 2 (two repeats, MacBook Pro). Screen lock does not
      change it
    - A Mac takes a new random address and a new 0x16 body on every wake
      (three lid cycles) while its AirPlay address:port stays; the scanner
      follows it by that address (st_phone_state.link_airplay_successor)
    - Nearby Info status bits 0x30: both set on every iPhone seen (3B, 33,
      3E, 30, 7F), clear on iPad (06, 4E, 42, 0D), Mac (0E, 08) and
      Apple TV (03); the iPhone family is taken from it
    - Advertised Tx power is not fixed per device: one iPad sent 17 dBm and
      later 3 dBm, so it does not identify a model
"""

import re

MSG_TYPES = {
    0x01: "Overflow Area",
    0x02: "iBeacon",
    0x03: "AirPrint",
    0x05: "AirDrop",
    0x06: "HomeKit",
    0x07: "Proximity Pairing",
    0x08: "Hey Siri",
    0x09: "AirPlay Target",
    0x0A: "AirPlay Source",
    0x0B: "Magic Switch",
    0x0C: "Handoff",
    0x0D: "Tethering Target (Wi-Fi settings)",
    0x0E: "Tethering Source (Instant Hotspot)",
    0x0F: "Nearby Action",
    0x10: "Nearby Info",
    0x12: "Find My",
}

# Nearby Action (0x0F) action types, furiousMAC messages/nearby_action.md.
NEARBY_ACTIONS = {
    0x01: "Apple TV Setup", 0x04: "Mobile Backup", 0x05: "Watch Setup",
    0x06: "Apple TV Pair", 0x07: "Internet Relay", 0x08: "Wi-Fi Password",
    0x09: "iOS Setup", 0x0A: "Repair", 0x0B: "Speaker Setup", 0x0C: "Apple Pay",
    0x0D: "Whole Home Audio Setup", 0x0E: "Developer Tools Pairing Request",
    0x0F: "Answered Call", 0x10: "Ended Call", 0x11: "DD Ping", 0x12: "DD Pong",
    0x13: "Remote Auto Fill", 0x14: "Companion Link Proximity",
    0x15: "Remote Management", 0x16: "Remote Auto Fill Pong", 0x17: "Remote Display",
    # Not in furiousMAC. Seen on a test iPhone (iOS 27.3.1) both times the
    # Share sheet was opened on a photo (the sheet offers AirDrop), carrying
    # the same 3-byte tag as the phone's Nearby Info message.
    0x33: "Share Sheet / AirDrop Ready",
}

# Apps identified by the 128-bit service UUID they advertise while in the
# foreground on iOS (and the overflow-area bit it hashes to in the background).
# Identified on a test iPhone (iOS 27.3.1) by opening and closing the app with
# marks: the UUID appeared each time the app came to the front (4 times) and
# disappeared each time it was closed or the phone locked (4 times).
APP_UUIDS = {
    "3E1D50CD-7E3E-427D-8E1C-B78AA87FE624": "Spotify",
}

# Proximity Pairing (0x07) model IDs. Only entries confirmed by a published
# source are named; any other ID is shown as hex.
PP_MODELS = {
    0x0E20: "AirPods Pro",   # furiousMAC messages/proximity_pairing.md
}

AIRPLAY_PORT = 7000

# Model identifier families, as read by Deep Interrogate from the standard
# GATT Device Information "Model Number" (iPhone15,2, iPad14,1, AppleTV11,1).
# The identifier is the device's own answer, so its family is certain.
MODEL_FAMILIES = (
    ("iPhone", "iPhone"), ("iPad", "iPad"), ("iPod", "iPod touch"),
    ("AppleTV", "Apple TV"), ("Watch", "Apple Watch"), ("AudioAccessory", "HomePod"),
    ("RealityDevice", "Apple Vision Pro"), ("MacBookPro", "Mac"), ("MacBookAir", "Mac"),
    ("MacBook", "Mac"), ("iMac", "Mac"), ("Macmini", "Mac"), ("MacPro", "Mac"), ("Mac", "Mac"),
)
_MODEL_ID = re.compile(r"^([A-Za-z]+)\d+,\d+$")


def model_family(model_id):
    """'iPad' for 'iPad14,1', 'Apple TV' for 'AppleTV11,1', else None."""
    m = _MODEL_ID.match((model_id or "").strip())
    if not m:
        return None
    return dict(MODEL_FAMILIES).get(m.group(1))


# Bluetooth Classic class a device declares itself, next to an AirPlay Target
# advertisement (Apple company ID) from the same address. Apple makes no other
# set-top box, and an AirPlay receiver that calls itself a desktop or laptop
# is a Mac. A HomePod or any other class stays a generic AirPlay Target.
AIRPLAY_CLASSES = {"Set-top Box": "Apple TV", "Desktop": "Mac", "Laptop": "Mac"}


def airplay_identity(tags):
    """'Apple TV' for AirPlay Target + Classic class Set-top Box, else None."""
    if "ACTIVE: AIRPLAY TARGET" not in tags:
        return None
    for t in tags:
        if t.startswith("CLASSIC CLASS: "):
            return AIRPLAY_CLASSES.get(t[len("CLASSIC CLASS: "):])
    return None


_NI_RAW = re.compile(r"NEARBY INFO RAW: STATUS ([0-9A-F]{2}) FLAGS ([0-9A-F]{2})")

# A stronger family replaces a weaker one on the same row, never the reverse;
# equal ranks keep the first, so two weak hints cannot flip back and forth.
FAMILY_RANK = {"Mac / Apple TV": 1, "iPhone / iPad": 2, "Mac": 2, "iPhone": 3}


def family_hint(tags):
    """The device family a device's own decoded tags point to, or None.

    iPhone          Nearby Info says mobile data is on (a cellular iPad
                    would match too; they are rare), or its status byte has
                    both bits 0x30 set: seen on every iPhone so far (five
                    status values from at least three iPhones), never on an
                    iPad, Mac or Apple TV (seven values)
    iPhone / iPad   the learned lock state or an app on screen (iOS and
                    iPadOS behave the same in every recording so far)
    Mac             not an iPhone by the status bits, Nearby Info data flag
                    0x01 set and never the mobile-data flag 0x02 (a Mac has
                    no cellular); one Mac so far, over two key periods, and
                    no iPad or Apple TV set 0x01
    Mac / Apple TV  the 8-byte AirPlay Target with flags 0x13, sent alike by
                    a MacBook Pro and an Apple TV
    Apple Watch states are decoded on their own and never get a family here.
    """
    if any("WRIST" in t for t in tags):
        return None
    if "MOBILE DATA: ON" in tags:
        return "iPhone"
    status = flags = None
    for t in tags:
        m = _NI_RAW.match(t)
        if m:
            status, flags = int(m.group(1), 16), int(m.group(2), 16)
    if status is not None and status & 0x30 == 0x30:
        return "iPhone"
    if any(t.startswith(("PHONE: ", "APP IN FOREGROUND:")) for t in tags):
        return "iPhone / iPad"
    if status is not None and flags & 0x01 and not flags & 0x02:
        return "Mac"
    if any(t.startswith("AIRPLAY RAW: FLAGS 13 ") and t.endswith(" LEN 8") for t in tags):
        return "Mac / Apple TV"
    return None


def gatt_identity(values):
    """(family, name) from Deep Interrogate reads {label: value}, else None.

    The name is the GAP Device Name ("iPad", "Apple TV", or the owner's own
    name on an iPhone); without one, the family is the name.
    """
    family = model_family(values.get("Model Number"))
    if not family:
        return None
    return family, (values.get("Device Name") or "").strip() or family


def tlvs(hexstr):
    """[(type, body_bytes), ...] from an Apple manufacturer payload (hex)."""
    s = "".join(ch for ch in (hexstr or "") if ch in "0123456789abcdefABCDEF")
    if len(s) % 2:
        s = s[:-1]
    try:
        b = bytes.fromhex(s)
    except ValueError:
        return []
    out, i = [], 0
    while i + 2 <= len(b):
        t, ln = b[i], b[i + 1]
        if t == 0x01:
            # Overflow area: no length byte, a fixed 16-byte (128-bit) bitmap.
            # iOS sets one hashed bit per service UUID that a background app
            # advertises (Apple CoreBluetooth: background apps' service UUIDs
            # go to the "overflow" area).
            out.append((t, b[i + 1:i + 17]))
            i += 17
            continue
        if t == 0 and ln == 0:
            break
        out.append((t, b[i + 2:i + 2 + ln]))
        i += 2 + ln
    return out


def describe(t, body):
    """Tags for one TLV (list of strings)."""
    tags = []
    if t == 0x09 and len(body) >= 6:
        ip = ".".join(str(x) for x in body[2:6])
        port = ""
        if len(body) >= 8:
            p = int.from_bytes(body[6:8], "big")
            port = f":{p}" if p == AIRPLAY_PORT else ""
        tags.append(f"AIRPLAY TARGET: {ip}{port}")
        tags.append(f"AIRPLAY RAW: FLAGS {body[0]:02X} SEED {body[1]:02X} LEN {len(body)}")
        tags.append("STATUS: AIRPLAY READY")
    elif t == 0x09 and len(body) == 1:
        # Sent for a few seconds when the receiver leaves its network (Wi-Fi
        # off, twice in a marked MacBook Pro recording), then 0x09 stops.
        tags.append("STATUS: OFF NETWORK")
        tags.append(f"AIRPLAY RAW: FLAGS {body[0]:02X} LEN 1")
    elif t == 0x0F and len(body) >= 2:
        name = NEARBY_ACTIONS.get(body[1])
        tags.append(f"NEARBY ACTION: {name}" if name else f"NEARBY ACTION: TYPE 0x{body[1]:02X}")
    elif t == 0x07 and len(body) >= 5 and body[0] == 0x01:
        model = int.from_bytes(body[1:3], "big")
        tags.append(f"MODEL: {PP_MODELS[model]}" if model in PP_MODELS else f"PP MODEL ID: 0x{model:04X}")
        right, left = body[4] >> 4, body[4] & 0x0F
        if left <= 10 and right <= 10:
            tags.append(f"BATTERY: L {left * 10}% R {right * 10}%")
    elif t == 0x07:
        tags.append("PROXIMITY PAIRING (ENCRYPTED FORMAT)")
    elif t == 0x01 and len(body) == 16:
        bits = [n for n in range(128) if body[n // 8] & (0x80 >> (n % 8))]
        if bits:
            tags.append("OVERFLOW AREA (BACKGROUND APPS): BIT " + ", ".join(str(n) for n in bits))
            # No app name from a bit: bits are shared hashes, so a name would be
            # a guess. Apps are only named from their full service UUID.
    elif t == 0x0C and len(body) >= 4:
        # clipboard flag (1), IV / sequence number (2), auth tag (1), encrypted (10).
        # The sequence number is little endian: on a test iPhone its low byte
        # stepped B9, BA, BB, BC as video apps took the foreground.
        clip = "YES" if body[0] else "NO"
        seq = int.from_bytes(body[1:3], "little")
        tags.append(f"HANDOFF: SEQ 0x{seq:04X}, CLIPBOARD COPY {clip}")
    elif t == 0x12 and len(body) == 2:
        tags.append(f"FIND MY: STATUS {body[0]:02X}, KEY BITS {body[1] & 0x03}")
    elif t == 0x10 and len(body) >= 2:
        # Status/action byte and data flags, shown raw. On a test iPhone the
        # status byte went 0x7C -> 0x34 on screen on and back on screen off
        # (twice each), but stayed 0x7C while a video app was open, so it is
        # not labelled until its meaning is pinned down.
        raw = f"NEARBY INFO RAW: STATUS {body[0]:02X} FLAGS {body[1]:02X}"
        tagged = bool(body[1] & 0x10) and len(body) >= 5
        if tagged:
            # 3-byte tag; it changes when the phone rotates its keys (with the
            # address), so it marks the period a learned lock polarity holds.
            raw += f" TAG {body[2:5].hex().upper()}"
            if len(body) > 5:
                # Optional bytes for data flags 0x02 and 0x01, shown raw. Across
                # several devices the byte that also appears alone with 0x02 comes
                # first, and the 0x01 byte (second) always ended in hex 8.
                # Meaning not yet known.
                raw += f" EXTRA {body[5:].hex().upper()}"
        tags.append(raw)
        if not tagged:
            # Wi-Fi and mobile data were verified only on Nearby Info with the
            # 3-byte tag (iPhones). A short form says nothing verified.
            return tags
        # Data flag 0x04 = Wi-Fi (furiousMAC). Verified on a test iPhone: Wi-Fi
        # off/on twice each in Control Center flipped the flags 1E <-> 18
        # within seconds. Control Center Wi-Fi only disconnects, so "OFF" may
        # also mean "not connected".
        tags.append("WI-FI: ON" if body[1] & 0x04 else "WI-FI: OFF / DISCONNECTED")
        # Data flags 0x01 and 0x02 each add one optional byte after the 3-byte
        # tag (length = 5 + one per set bit). Verified on a test iPhone: 0x02
        # cleared within seconds each time mobile data was turned off (twice)
        # and came back each time it was turned on (twice), with Wi-Fi on.
        # It also clears with Wi-Fi off or in airplane mode, and Wi-Fi-only
        # devices never set it, so only "ON" is decoded here; the scanner adds
        # "MOBILE DATA: OFF" for an address already seen with it on, while
        # Wi-Fi is on (signaltactics.apply_mobile_data).
        if body[1] & 0x02:
            tags.append("MOBILE DATA: ON")
    return tags

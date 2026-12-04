"""
Community passive decoders.

This is where the library grows. Two ways to add one:

1. The explicit way (see ruuvi_tag / microsoft below): write a function, tag it
   with @passive_decoder, and mutate the ctx dict. Use this when you need real
   logic (parsing payload bytes, several conditions).

2. The quick way: call brand() for a simple "company ID -> label + icon + tag"
   decoder. Great for naming a device and giving it an icon.

All decoders run AFTER the built-in detection in signaltactics.py and only set
detected_type/icon when still empty, so they never clobber the richer built-in
decoders (Apple, LG, Samsung, Sony, Meta). Company IDs are from the Bluetooth SIG
assigned-numbers list (see docs/DECODER_SOURCES.md). Keep decoders pure: read
from ctx, write back to ctx, no I/O.
"""
from .registry import passive_decoder


def brand(company_id, label, icon, tag):
    """Register a simple company-ID decoder: label + icon + one intel tag."""
    @passive_decoder(company_id=company_id, name=label)
    def _fn(ctx, _l=label, _i=icon, _t=tag):
        ctx["detected_type"] = ctx.get("detected_type") or _l
        ctx["icon"] = ctx.get("icon") or _i
        ctx["intel"].append(_t)
    return _fn


# --- Explicit decoders (with logic) ---

@passive_decoder(company_id="0499", name="Ruuvi")
def ruuvi_tag(ctx):
    """Ruuvi environmental tags advertise under company ID 0x0499."""
    ctx["detected_type"] = ctx.get("detected_type") or "Ruuvi Sensor"
    ctx["icon"] = ctx.get("icon") or "network-wireless"
    ctx["intel"].append("🌡️ RUUVI TAG")


@passive_decoder(company_id="0006", name="Microsoft")
def microsoft_swift_pair(ctx):
    """Microsoft (0x0006): Windows devices and Swift Pair accessory beacons."""
    ctx["detected_type"] = ctx.get("detected_type") or "Microsoft Device"
    ctx["icon"] = ctx.get("icon") or "computer"
    mfg = (ctx.get("mfg_hex") or "").upper()
    if mfg[4:6] in ("01", "02", "03"):
        ctx["intel"].append("🪟 SWIFT PAIR (pairing)")


@passive_decoder(name="Tile")
def tile_tracker(ctx):
    """Tile trackers: company ID 0x067C, or legacy service UUID 0xFEED."""
    mfg = (ctx.get("mfg_hex") or "").upper()
    uuids = str(ctx.get("uuid_names") or "")
    if mfg.startswith("067C") or "Tile" in uuids:
        ctx["detected_type"] = ctx.get("detected_type") or "Tile Tracker"
        ctx["icon"] = ctx.get("icon") or "network-wireless"
        ctx["intel"].append("🔎 TILE TRACKER")


# --- Quick brand decoders (company ID -> label) ---

# Wearables & fitness
brand("0087", "Garmin Wearable",     "wearable", "⌚ GARMIN")
brand("0157", "Amazfit / Mi Band",   "wearable", "⌚ HUAMI (Amazfit/Mi Band)")
brand("006B", "Polar (fitness)",     "wearable", "❤️ POLAR")
brand("009F", "Suunto Watch",        "wearable", "⌚ SUUNTO")
brand("03FF", "Withings Health",     "wearable", "⚖️ WITHINGS")

# Audio
brand("05A7", "Sonos Speaker",       "audio-card",    "🔊 SONOS")
brand("009E", "Bose Audio",          "audio-headset", "🎧 BOSE")
brand("0057", "Harman / JBL Audio",  "audio-headset", "🎧 HARMAN / JBL")
brand("0CC2", "Anker / soundcore",   "audio-headset", "🎧 ANKER / SOUNDCORE")
brand("00CC", "Beats Audio",         "audio-headset", "🎧 BEATS")
brand("065A", "Marshall Audio",      "audio-headset", "🎧 MARSHALL")

# Smart home / assistants
brand("00E0", "Google / Nest",       "network-wireless", "🔎 GOOGLE FAST PAIR / NEST")
brand("0171", "Amazon / Echo",       "network-wireless", "🔊 AMAZON ECHO")

# Sensors & DIY
brand("038F", "Xiaomi Device",       "network-wireless", "📡 XIAOMI")
brand("02E5", "ESP32 / DIY",         "network-wireless", "🔧 ESPRESSIF (ESP32)")
brand("0059", "Nordic / DIY BLE",    "network-wireless", "🔧 NORDIC")
brand("0E29", "Flipper Zero",        "network-wireless", "🐬 FLIPPER ZERO")

# Trackers & peripherals
brand("08C3", "Chipolo Tracker",     "network-wireless", "🔎 CHIPOLO")
brand("01DA", "Logitech Device",     "input-mouse",      "🖱️ LOGITECH")

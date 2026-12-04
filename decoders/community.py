"""
Community passive decoders.

This is where the library grows. Add a new decoder by writing a small function
and tagging it with @passive_decoder. See docs/ADDING_DECODERS.md for the full
field reference. Keep decoders pure: read from ctx, write back to ctx, no I/O.

These run AFTER the built-in detection in signaltactics.py, and only set
detected_type/icon when they are still empty, so they never clobber the richer
built-in decoders (Apple, LG, Samsung, Sony, Meta).
"""
from .registry import passive_decoder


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
    # Swift Pair beacons start with scenario byte 0x01/0x02/0x03 after the company ID.
    if mfg[4:6] in ("01", "02", "03"):
        ctx["intel"].append("🪟 SWIFT PAIR (pairing)")


@passive_decoder(company_id="0087", name="Garmin")
def garmin(ctx):
    """Garmin (0x0087): watches, bike computers, fitness wearables."""
    ctx["detected_type"] = ctx.get("detected_type") or "Garmin Wearable"
    ctx["icon"] = ctx.get("icon") or "wearable"
    ctx["intel"].append("⌚ GARMIN")


@passive_decoder(company_id="00E0", name="GoogleNest")
def google_nest(ctx):
    """Google / Nest (0x00E0): Fast Pair and Nest / Home devices."""
    ctx["detected_type"] = ctx.get("detected_type") or "Google / Nest"
    ctx["icon"] = ctx.get("icon") or "network-wireless"
    ctx["intel"].append("🔎 GOOGLE FAST PAIR / NEST")


@passive_decoder(name="Tile")
def tile_tracker(ctx):
    """Tile trackers advertise service UUID 0xFEED (matched via decoded UUIDs)."""
    uuids = str(ctx.get("uuid_names") or "")
    if "Tile" in uuids:
        ctx["detected_type"] = ctx.get("detected_type") or "Tile Tracker"
        ctx["icon"] = ctx.get("icon") or "network-wireless"
        ctx["intel"].append("🔎 TILE TRACKER")

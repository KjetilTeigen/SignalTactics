"""
Community passive decoders.

This is where the library grows. Add a new decoder by writing a small function
and tagging it with @passive_decoder. See docs/ADDING_DECODERS.md for the full
guide. Keep decoders pure: read from ctx, write back to ctx, no I/O.
"""
from .registry import passive_decoder


@passive_decoder(company_id="0499", name="Ruuvi")
def ruuvi_tag(ctx):
    """Ruuvi environmental tags advertise under company ID 0x0499."""
    ctx["detected_type"] = ctx.get("detected_type") or "Ruuvi Sensor"
    ctx["icon"] = ctx.get("icon") or "network-wireless"
    ctx["intel"].append("\U0001F321\uFE0F RUUVI TAG")

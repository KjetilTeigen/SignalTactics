"""
Drop-in passive decoder registry for SignalTactics.

Any module under decoders/ can register a passive decoder with the
@passive_decoder decorator. The live scanner calls run_passive() for every
advertisement it sees, letting your decoder enrich the device record shown on
the radar - no need to touch the core scanner.

A decoder receives one dict (ctx) and mutates it in place. Useful inputs:
    ctx["mfg_hex"]       manufacturer data, "CID (Name):PAYLOADHEX", several joined
                         by " | ". Use mfg_payload(ctx, "00C4") to get just the
                         payload hex for one company ID.
    ctx["vendor"]        resolved vendor name (OUI / company ID)
    ctx["name"]          best advertised name (may be empty)
    ctx["svc_data_hex"]  service-data hex
    ctx["uuid_names"]    decoded service UUID names
    ctx["service_count"] number of advertised services
Set or append to:
    ctx["detected_type"] human label, e.g. "Ruuvi Sensor"
    ctx["icon"]          UI icon key (see iconMap in ui_template.html)
    ctx["ble_class"]     device-class override, e.g. "Set-Top Box / TV"
    ctx["intel"]         list of tag strings shown on the radar
"""

_PASSIVE = []


def passive_decoder(company_id=None, name=None):
    """Register a passive decoder.

    company_id: 4-char hex string matched against the start of ctx['mfg_hex'].
                Pass None to be called for every advertisement.
    """
    def _wrap(fn):
        _PASSIVE.append({"cid": (company_id or "").upper(), "fn": fn,
                         "name": name or fn.__name__})
        return fn
    return _wrap


def _mfg_entries(ctx):
    """[(company_id, payload_hex), ...] parsed from ctx['mfg_hex']."""
    out = []
    for part in (ctx.get("mfg_hex") or "").upper().split("|"):
        part = part.strip()
        if len(part) < 4:
            continue
        payload = part.rsplit(":", 1)[1].strip() if ":" in part else ""  # last colon: notes like "[POWER: ON]" sit before it
        out.append((part[:4], payload))
    return out


def mfg_payload(ctx, company_id):
    """Manufacturer payload hex (upper case, no company ID) for one company, or ''."""
    cid = (company_id or "").upper()
    for c, payload in _mfg_entries(ctx):
        if c == cid:
            return payload
    return ""


def run_passive(ctx):
    """Run every registered decoder against one advertisement context."""
    cids = {c for c, _ in _mfg_entries(ctx)}
    for entry in _PASSIVE:
        cid = entry["cid"]
        if cid and cid not in cids:
            continue
        try:
            entry["fn"](ctx)
        except Exception:
            # A broken community decoder must never crash the scanner.
            pass


def registered():
    """Names of all registered passive decoders (for diagnostics)."""
    return [e["name"] for e in _PASSIVE]


# Load the bundled community decoders so they self-register on import.
from . import community  # noqa: E402,F401

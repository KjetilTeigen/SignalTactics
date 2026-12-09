"""
Drop-in passive decoder registry for SignalTactics.

The plumbing behind the community decoders at the bottom of
decoders/passive.py: they register with the @passive_decoder decorator, and
run_passive() calls them for every advertisement the scanner sees, so a new
decoder never needs changes to the core scanner.

A decoder receives one dict (ctx) and mutates it in place. Useful inputs:
    ctx["mfg_hex"]       manufacturer data, "CID (Name):PAYLOADHEX", several joined
                         by " | ". Use mfg_payload(ctx, "00C4") to get just the
                         payload hex for one company ID.
    ctx["vendor"]        resolved vendor name (OUI / company ID)
    ctx["name"]          best advertised name (may be empty)
    ctx["svc_data_hex"]  service-data hex
    ctx["uuid_names"]    decoded service UUID names
    ctx["service_uuids"] raw advertised service UUIDs (when available). Use
                         service_uuids(ctx) to get every 16-bit UUID seen in
                         the advertisement, from all of the fields above.
    ctx["service_count"] number of advertised services
Set or append to:
    ctx["detected_type"] human label, e.g. "Ruuvi Sensor"
    ctx["icon"]          UI icon key (see iconMap in ui_template.html)
    ctx["ble_class"]     device-class override, e.g. "Set-Top Box / TV"
    ctx["intel"]         list of tag strings shown on the radar
"""

import re

_PASSIVE = []


def passive_decoder(company_id=None, name=None, service_uuid=None, name_match=None):
    """Register a passive decoder.

    Selectors decide which advertisements the decoder is called for. It runs
    when any one of its selectors matches, and for every advertisement when it
    declares none.

    company_id:   4-char hex company ID, matched against ctx['mfg_hex'].
    service_uuid: 4-char hex 16-bit service UUID (e.g. "FE0F"), matched against
                  the advertised service UUIDs and service data.
    name_match:   regular expression, searched case-insensitively in the
                  advertised name.
    name:         label for diagnostics (defaults to the function name).
    """
    def _wrap(fn):
        _PASSIVE.append({
            "cid": (company_id or "").upper(),
            "uuid": (service_uuid or "").upper().replace("0X", ""),
            "name_re": re.compile(name_match, re.IGNORECASE) if name_match else None,
            "fn": fn, "name": name or fn.__name__,
        })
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


_HEX16 = re.compile(r"0X([0-9A-F]{4})")
_NAME_TO_UUIDS = None


def _uuid_names_index():
    """Service names from COMMON_UUIDS mapped back to their 16-bit UUIDs."""
    global _NAME_TO_UUIDS
    if _NAME_TO_UUIDS is None:
        _NAME_TO_UUIDS = {}
        try:
            from st_config import COMMON_UUIDS
            for uuid, label in COMMON_UUIDS.items():
                _NAME_TO_UUIDS.setdefault(label.upper(), set()).add(uuid.upper())
        except Exception:
            pass
    return _NAME_TO_UUIDS


def _short_uuid(text):
    """4-hex 16-bit UUID from "FE0F", "0xFE0F" or a SIG-base 128-bit form, else ''."""
    t = str(text).strip().upper().replace("0X", "")
    if len(t) == 4:
        return t
    if len(t) >= 8 and t.startswith("0000"):
        return t[4:8]
    return ""


_FULL128 = re.compile(r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}")
_SIG_BASE = "-0000-1000-8000-00805F9B34FB"


def service_uuids(ctx):
    """Set of service UUIDs seen in one advertisement, gathered from the raw
    UUID list, the decoded names and the service data. SIG UUIDs appear as
    4-hex 16-bit values ("FE0F"); vendor 128-bit UUIDs appear in full,
    upper case ("31BA0001-6085-4726-BE45-040C957391B5")."""
    out = set()
    for u in ctx.get("service_uuids") or []:
        full = str(u).strip().upper()
        if _FULL128.fullmatch(full) and not full.endswith(_SIG_BASE):
            out.add(full)
            continue
        s = _short_uuid(u)
        if s:
            out.add(s)
    index = _uuid_names_index()
    for token in (ctx.get("uuid_names") or "").split("|"):
        token = token.strip().upper()
        if not token:
            continue
        m = _HEX16.fullmatch(token)
        if m:
            out.add(m.group(1))
        elif _FULL128.fullmatch(token) and not token.endswith(_SIG_BASE):
            out.add(token)
        else:
            out.update(index.get(token, ()))
    for part in (ctx.get("svc_data_hex") or "").split("|"):
        s = _short_uuid(part.split(":", 1)[0])
        if s:
            out.add(s)
    return out


def _selected(entry, cids, ctx, cache):
    """True when one of the decoder's selectors matches (or it has none)."""
    has_selector = False
    if entry["cid"]:
        has_selector = True
        if entry["cid"] in cids:
            return True
    if entry["uuid"]:
        has_selector = True
        if "uuids" not in cache:
            cache["uuids"] = service_uuids(ctx)
        if entry["uuid"] in cache["uuids"]:
            return True
    if entry["name_re"] is not None:
        has_selector = True
        if entry["name_re"].search(ctx.get("name") or ""):
            return True
    return not has_selector


def run_passive(ctx):
    """Run every registered decoder against one advertisement context."""
    cids = {c for c, _ in _mfg_entries(ctx)}
    cache = {}
    for entry in _PASSIVE:
        if not _selected(entry, cids, ctx, cache):
            continue
        try:
            entry["fn"](ctx)
        except Exception:
            # A broken community decoder must never crash the scanner.
            pass


def registered():
    """Names of all registered passive decoders (for diagnostics)."""
    from . import passive  # noqa: F401  (decoders self-register when it loads)
    return [e["name"] for e in _PASSIVE]

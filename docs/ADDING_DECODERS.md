# Adding Support for More Devices

This is the heart of the project: teaching SignalTactics to recognise and decode
more devices. This guide shows exactly where device knowledge lives and how to
add to it.

## How identification works

```
BLE advertisement ─▶ master_telemetry_callback()  ─▶ decoder registry ─▶ radar + list
  (company ID,         (built-in detection:            (decoders/ modules,
   service UUIDs,       Apple, LG, Samsung, Sony...)     your drop-in decoders)
   service data)

press DEEP INTERROGATE ─▶ connect ─▶ decode_gatt_characteristic()  ─▶ intel
  (active GATT read)                  (decoders/BT_GATT.py)
```

Every advertisement is enriched in two stages: the built-in detection in
`master_telemetry_callback` (inside `signaltactics.py`), then the **decoder
registry**, which runs every community decoder under `decoders/`. Your decoders
can add intel tags, set a device type/icon, or override the class.

There are four places you can add knowledge, easiest first.

---

## 1. Name a manufacturer (easiest)

Every advertisement carries a 16-bit **company ID**. Map it to a name in
`MFG_DICT` in `st_config.py`:

```python
MFG_DICT = {
    "004C": "Apple, Inc.", "0075": "Samsung", "00C4": "LG Electronics",
    "0499": "Ruuvi Innovations",   # add yours: key = company ID, uppercase hex
}
```

For a huge, ready-made list of company IDs and UUIDs, see the Nordic Bluetooth
Numbers Database in [`DECODER_SOURCES.md`](DECODER_SOURCES.md).

## 2. Write a drop-in passive decoder (the main way)

This is the pluggable path and the one to prefer. Add a function to
`decoders/community.py` (or a new module imported from `decoders/registry.py`)
and tag it with `@passive_decoder`. The scanner calls it for every matching
advertisement, no core changes needed.

```python
from .registry import passive_decoder

@passive_decoder(company_id="0499", name="Ruuvi")
def ruuvi_tag(ctx):
    ctx["detected_type"] = ctx.get("detected_type") or "Ruuvi Sensor"
    ctx["icon"] = ctx.get("icon") or "network-wireless"
    ctx["intel"].append("🌡️ RUUVI TAG")
```

`company_id` is matched against the start of `ctx["mfg_hex"]`; pass `None` to run
on every advertisement (for example to match on a service UUID instead). Your
function receives one `ctx` dict and mutates it in place:

| Read from `ctx` | Meaning |
| :--- | :--- |
| `mfg_hex` | manufacturer payload hex (first 4 chars = company ID) |
| `vendor` | resolved vendor name |
| `name` | best advertised name (may be empty) |
| `svc_data_hex` | service-data hex |
| `uuid_names` | decoded service UUID names |
| `service_count` | number of advertised services |

| Write to `ctx` | Effect |
| :--- | :--- |
| `detected_type` | human label shown on the radar |
| `icon` | UI icon key (see `iconMap` in `ui_template.html`) |
| `ble_class` | device-class override, e.g. `"Set-Top Box / TV"` |
| `intel` (list) | append tag strings shown on the radar |

Keep decoders pure (no I/O) and defensive; a decoder that raises is caught and
skipped, so it can never crash the scanner. Check your decoder loads with:

```bash
python3 -c "import decoders.registry as r; print(r.registered())"
```

**Figuring out the bytes:** use `hex_diff_analyzer.py` while toggling the device
to find which bytes are state vs rolling counters (that is how the LG TV on/off
signature was found). See [`DEVICE_SIGNATURES.md`](DEVICE_SIGNATURES.md).

## 3. Extend the built-in detection

The richest detection (Apple iPhone vs iPad vs Watch, LG power states, Android
STBs) still lives inline in `master_telemetry_callback` in `signaltactics.py`,
dispatched on the company ID. Over time this is migrating into registry modules.
For now, deep vendor-specific logic can go here; anything new should prefer the
registry in step 2.

## 4. Decode an active GATT characteristic

When you press **DEEP INTERROGATE**, the tool reads standard GATT
characteristics. Add an entry to `SIG_DECODERS` in `decoders/BT_GATT.py`:

```python
SIG_DECODERS = {
    "00002a19": ("Battery Level", "uint8", "🔋"),
    "00002a50": ("PnP ID", "hex"),   # add simple text/number characteristics
}
```

For anything beyond a plain string or integer, write a small helper (see
`decode_env_temp` / `decode_heart_rate`) and reference it with the `"custom"`
type. Keep helpers pure: bytes in, string out.

---

## Submitting without coding

You do not have to write any of this. Capture the device and open an issue, and
someone can turn it into a decoder. See [`../CONTRIBUTING.md`](../CONTRIBUTING.md).

## AI assistant prompt

Paste this, plus your capture, into a capable AI assistant to draft a decoder.
Always read and test the result before opening a PR.

---

> **System prompt: BLE reverse engineering and decoder builder**
>
> You are an expert Python developer and BLE reverse engineer working on the
> `SignalTactics` repository. New device support is added as drop-in passive
> decoders in `decoders/community.py` using the `@passive_decoder(company_id=...)`
> decorator; each decoder receives a `ctx` dict and mutates `ctx["detected_type"]`,
> `ctx["icon"]`, `ctx["ble_class"]` and appends to `ctx["intel"]`. Manufacturer
> names live in `MFG_DICT` (`st_config.py`); active GATT characteristics live in
> `SIG_DECODERS` (`decoders/BT_GATT.py`).
>
> **Task:** Analyse the capture below (advertisement, hex diff, or
> `gatt_profile_*.json`). Identify the company ID, rolling counters vs static
> state flags, service UUID changes, and readable GATT characteristics. Produce:
> (a) any `MFG_DICT` entry, (b) a `@passive_decoder` function for
> `decoders/community.py`, and (c) any new `SIG_DECODERS` entries. Keep code pure
> and defensive.
>
> **Capture data:**
> `[PASTE YOUR CAPTURE HERE]`

---

Then test against a real device, sanitise identifiers, and open a PR. Welcome to
the library.

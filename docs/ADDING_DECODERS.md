# Adding Support for More Devices

This is the heart of the project: teaching SignalTactics to recognise and decode
more devices. This guide shows exactly where device knowledge lives and how to
add to it.

## How identification works

```
BLE advertisement ─▶ decoders/passive.py: decode()  ─▶ COMMUNITY DECODERS ─▶ radar + list
  (company ID,         (built-in detection:              (bottom of passive.py,
   service UUIDs,       Apple, LG, Samsung, Sony...)      your drop-in decoders)
   service data)

press DEEP INTERROGATE ─▶ connect ─▶ decode_gatt_characteristic()  ─▶ intel
  (active GATT read)                  (decoders/BT_GATT.py)
```

Every advertisement is enriched in two stages, both in `decoders/passive.py`:
the built-in detection in `decode()`, then the **community decoders** at the
bottom of the same file. Your decoders can add intel tags, report a state, set a
device type/icon, or override the class. `signaltactics.py` never needs to change.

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

This is the pluggable path and the one to prefer. Add a function to the
**COMMUNITY DECODERS** section at the bottom of `decoders/passive.py`, tag it
with `@passive_decoder`, and credit yourself with `Contributed by: @your-handle`
in the docstring. The scanner calls it for every matching
advertisement, no core changes needed.

```python
@passive_decoder(company_id="0499", name="Ruuvi")
def ruuvi_tag(ctx):
    """Ruuvi environmental tags. Contributed by: @your-github-handle"""
    ctx["detected_type"] = ctx.get("detected_type") or "Ruuvi Sensor"
    ctx["icon"] = ctx.get("icon") or "network-wireless"
    ctx["intel"].append("RUUVI TAG")
```

Selectors decide which advertisements a decoder is called for. It runs when
any one of its selectors matches, and for every advertisement when it declares
none:

| Selector | Matches |
| :--- | :--- |
| `company_id="0499"` | a manufacturer block with that Bluetooth company ID |
| `service_uuid="FE0F"` | that 16-bit service UUID, in the advertised service list or the service data. A vendor 128-bit UUID works too, written in full: `service_uuid="31BA0001-6085-4726-BE45-040C957391B5"` |
| `name_match=r"^ZAP\d{6}"` | a regular expression, searched case-insensitively in the advertised name |

Many devices send no manufacturer data at all (lights, headsets, cars), but do
advertise a service UUID allocated to their maker, or a structured name:

```python
@passive_decoder(service_uuid="FE0F", name="Philips Hue")
def philips_hue(ctx):
    """Philips Hue lights (0xFE0F is allocated to Signify).
    Contributed by: @your-github-handle"""
    ctx["detected_type"] = ctx.get("detected_type") or "Philips Hue Light"
    ctx["intel"].append("SIGNIFY / HUE")
```

Prefer a selector backed by an allocation (a company ID, or a 16-bit UUID from
the Bluetooth SIG member list) over a name, since names can be changed by the
owner. Selectors can be combined, e.g.
`@passive_decoder(company_id="3300", service_uuid="FEBE")`.

To get the raw payload bytes for a company, use `mfg_payload(ctx, "0499")`: it
returns the payload as upper-case hex without the company ID, or an empty
string. `service_uuids(ctx)` returns every 16-bit service UUID seen in the
advertisement as a set of upper-case hex strings. Your function receives one
`ctx` dict and mutates it in place:

| Read from `ctx` | Meaning |
| :--- | :--- |
| `mfg_hex` | manufacturer data as `CID (Name):PAYLOADHEX`, several joined by ` \| ` (use `mfg_payload()` for the bytes) |
| `vendor` | resolved vendor name |
| `name` | best advertised name (may be empty) |
| `svc_data_hex` | service-data hex |
| `uuid_names` | decoded service UUID names |
| `service_uuids` | raw advertised service UUIDs, when available (use `service_uuids(ctx)` for a normalised set) |
| `service_count` | number of advertised services |

| Write to `ctx` | Effect |
| :--- | :--- |
| `detected_type` | human label shown on the radar |
| `icon` | UI icon key (see `iconMap` in `ui_template.html`) |
| `ble_class` | device-class override, e.g. `"Set-Top Box / TV"` |
| `intel` (list) | append tag strings shown on the radar |

### Reporting a state (the important part)

Telling us *what* a device is gets it a label. Telling us what it is *doing*
is what makes SignalTactics different. If the bytes you found encode a state,
emit it as one tag with one of these prefixes:

| Prefix | Use it for | Examples |
| :--- | :--- | :--- |
| `POWER:` | power modes | `POWER: ON`, `POWER: STANDBY (Ready)`, `POWER: DEEP STANDBY` |
| `STATUS:` | activity, worn, with owner | `STATUS: ON WRIST / UNLOCKED`, `STATUS: OFF FACE / ASLEEP` |
| `MGMT:` | operational mode of infrastructure | `MGMT: PRODUCTION` |
| `WI-FI:` | radio on/off reported in the advertisement | `WI-FI: ON`, `WI-FI: OFF / DISCONNECTED` |

A tag with one of these prefixes becomes the device's **state**: it gets its own
STATE column, it is remembered when a later packet does not carry it, and every
change is logged to the Events feed as `Device: OLD -> NEW`. The UI colours it by
meaning, so use the usual words where they fit: `ON`, `ACTIVE`, `IN USE`,
`AWAKE` read green; `STANDBY`, `IDLE` read amber; `DEEP SLEEP`, `OFF`,
`LOCKED`, `ASLEEP` read grey. Emit at most one state tag per advertisement, and
do not emit a state you are guessing at: if a byte value is unknown, say
nothing rather than flap. Plain tags like `RUUVI TAG` stay as information.

```python
@passive_decoder(company_id="FFFF", name="Example lamp")
def example_lamp(ctx):
    state = mfg_payload(ctx, "FFFF")[2:4]   # byte 1 of the payload
    if state == "01":
        ctx["intel"].append("POWER: ON")
    elif state == "00":
        ctx["intel"].append("POWER: STANDBY")
```

Keep decoders pure (no I/O) and defensive; a decoder that raises is caught and
skipped, so it can never crash the scanner. Check your decoder loads with:

```bash
python3 -c "import decoders.registry as r; print(len(r.registered()), r.registered())"
```

**Figuring out the bytes:** use `hex_diff_analyzer.py` while toggling the device
to find which bytes are state vs rolling counters (that is how the LG TV on/off
signature was found). The step-by-step method is in
[`READING_HEX_CHANGES.md`](READING_HEX_CHANGES.md); decoded devices are in
[`DEVICE_SIGNATURES.md`](DEVICE_SIGNATURES.md).

## 3. Extend the built-in detection

The richest detection (Apple iPhone vs iPad vs Watch, LG and Samsung power
states, Android STBs) is the built-in `decode()` at the top of
`decoders/passive.py`, dispatched on the company ID. Improve it there when you
are refining a device it already knows; anything new should be a community
decoder (step 2). If a decoder needs to remember something between packets
(like the Samsung TV debounce), keep that memory in a module-level dict in
`passive.py`, never in the scanner's device table.

## 4. Decode an active GATT characteristic

When you press **DEEP INTERROGATE**, the tool reads standard GATT
characteristics. Add an entry to `SIG_DECODERS` in `decoders/BT_GATT.py`:

```python
SIG_DECODERS = {
    "00002a19": ("Battery Level", "uint8", ""),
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
> decoders in the COMMUNITY DECODERS section at the bottom of
> `decoders/passive.py` using the `@passive_decoder` decorator, selected by
> `company_id=`, `service_uuid=` (16-bit SIG-allocated UUID) and/or
> `name_match=` (regex on the advertised name); each decoder receives a `ctx` dict and mutates `ctx["detected_type"]`,
> `ctx["icon"]`, `ctx["ble_class"]` and appends to `ctx["intel"]`. A decoded state
> (on/off, standby, worn/removed) is appended as exactly one tag prefixed
> `POWER:`, `STATUS:`, `MGMT:` or `WI-FI:`, and only for byte values that are confirmed. Manufacturer
> names live in `MFG_DICT` (`st_config.py`); active GATT characteristics live in
> `SIG_DECODERS` (`decoders/BT_GATT.py`).
>
> **Task:** Analyse the capture below (advertisement, hex diff, or
> `gatt_profile_*.json`). Identify the company ID, rolling counters vs static
> state flags, service UUID changes, and readable GATT characteristics. Produce:
> (a) any `MFG_DICT` entry, (b) a `@passive_decoder` function for
> the community section of `decoders/passive.py` (with a "Contributed by:"
> line in its docstring), and (c) any new `SIG_DECODERS` entries. Keep code pure
> and defensive.
>
> **Capture data:**
> `[PASTE YOUR CAPTURE HERE]`

---

Then test against a real device, sanitise identifiers, and open a PR. Welcome to
the library.

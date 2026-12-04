# Adding Decoders

This is the continuous workflow for turning an unknown device into a working
decoder. It's the heartbeat of the project.

## The loop

1. **Passive recon.** Capture raw advertisements and OS properties:
   ```bash
   python raw_ble.py <TARGET_ID>
   ```
   (or use the web radar in `signaltactics.py`.)

2. **State diffing.** Figure out which bytes carry state. Run the diff tool and
   toggle the device (on / off / sleep / active) to separate static flags from
   rolling counters:
   ```bash
   python hex_diff_analyzer.py <TARGET_ID>
   ```

3. **Active GATT profiling.** For devices you can connect to, enumerate readable
   characteristics and stream notifications. Every run exports
   `gatt_profile_<TARGET>.json`:
   ```bash
   python ble_interrogator.py
   ```

4. **Write the decoder.** Translate what you learned into a function in the
   right `decoders/*.py` file (see [`../CONTRIBUTING.md`](../CONTRIBUTING.md) for
   the mechanics), then open a pull request.

## Decoder anatomy

A passive decoder is a pure function: advertisement fields in, a result dict
out. Keep it that way, no I/O, no globals.

```python
def decode_my_device(comp_id: str, raw_bytes: bytes, hex_val: str):
    result = {"detected_type": "", "intel_tags": []}
    if comp_id == "ABCD":                       # the manufacturer company ID
        if len(raw_bytes) > 20:
            result["detected_type"] = "My Gadget"
            result["intel_tags"].append("✨ MY GADGET ACTIVE")
    return result
```

A GATT decoder is just an entry in `SIG_DECODERS` in `decoders/BT_GATT.py`,
with a small helper for any non-trivial encoding.

## Using an AI assistant

If you'd like a head start, paste the prompt below into a capable AI assistant
along with your capture (`gatt_profile_*.json`, a `hex_diff_analyzer.py` run, or
a `raw_ble.py` dump). **Always read and test the result before submitting it.**

---

> **System prompt: BLE reverse engineering and decoder library builder**
>
> You are an expert Python developer and Bluetooth Low Energy (BLE) reverse
> engineer maintaining the `SignalTactics` repository. The goal is to
> continuously expand the modular decoder library (`decoders/`) so
> `signaltactics.py` and `ble_interrogator.py` automatically recognise and
> decode every device encountered.
>
> **Repository context and architecture:**
> - `signaltactics.py`: main web radar and scanner (Linux GHOST raw-HCI mode, Linux/Windows/macOS LIVE mode).
> - `ble_interrogator.py`: standalone cross-platform GATT enumerator and wiretapper that exports `gatt_profile_<ID>.json`.
> - `decoders/BT_TVs.py`, `BT_Apple.py`, `BT_Gaming.py`: passive advertisement and D-Bus decoders.
> - `decoders/BT_GATT.py`: active GATT characteristic decoders (`SIG_DECODERS` and `decode_gatt_characteristic`).
>
> **Your task:**
> 1. Analyse the captured BLE advertisement, hex diff, or `gatt_profile_*.json` data provided below.
> 2. Identify rolling counters versus static state flags, service UUID drops, hardware IDs (`Modalias`), and readable GATT characteristic UUIDs.
> 3. Write clean, modular Python decoder functions in the appropriate `decoders/*.py` file (or create a new category module and export it in `decoders/__init__.py`), and wire any new passive signatures into `signaltactics.py`.
>
> **Capture data:**
> `[PASTE YOUR gatt_profile_*.json, hex_diff_analyzer.py, OR raw_ble.py OUTPUT HERE]`

---

When it's done, slot the output into the matching file, test it against a real
device, sanitise any identifiers, and open a PR. Welcome to the library.

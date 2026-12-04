# Contributing to SignalTactics

Thank you for helping map the Bluetooth world. This project only works if the community pitches in, so contributions of every size are genuinely welcome, from "here is a weird device I found" all the way to a polished decoder module.

There are three ways to help, in rough order of effort.

## 1. Submit a device capture (no coding needed)

This is the most valuable thing you can do, and it takes two minutes.

1. Run a capture of the device you're curious about:
   ```bash
   python raw_ble.py <TARGET_ID>        # quick snapshot
   # or, for a device you can connect to:
   python ble_interrogator.py           # pick the target, it exports gatt_profile_<ID>.json
   ```
2. [Open a **New device capture** issue](../../issues/new/choose).
3. Paste the terminal output (or attach the `gatt_profile_*.json`). Tell us what the device is and, if you can, what it was *doing* (on, off, sleeping, playing, pairing).

That's it. Someone in the community (or the maintainer) can turn it into a decoder.

**Please scrub anything you consider private before posting.** A capture includes device identifiers. Share captures of your own gear, and feel free to redact the last octets of a MAC address.

## 2. Diff a device's states

Half the fun is figuring out which bytes mean "on" versus "off". The `hex_diff_analyzer.py` tool makes this easy:

```bash
python hex_diff_analyzer.py <TARGET_ID>
```

Now toggle the device: turn the TV on and off, wake the controller, start playing. Watch which bytes change (those are state flags) and which just tick upwards (those are rolling counters). Post your findings in an issue. This is often the key that unlocks a new decoder.

## 3. Write or improve a decoder (coding)

Decoders live in `decoders/` and are deliberately small and modular. Each file handles a category of device.

| File | Covers |
| :--- | :--- |
| `BT_TVs.py` | TVs and set-top boxes (LG, Samsung, Android/Vantiva STBs) |
| `BT_Apple.py` | Apple Continuity (`0x004C`) and hardware ID |
| `BT_Gaming.py` | Consoles and controllers (Sony, Meta) |
| `BT_GATT.py` | Active GATT characteristics (battery, temperature, heart rate, device info) |

### To add a passive decoder

1. Find (or create) the right category file in `decoders/`.
2. Write a function that takes the advertisement fields and returns a result dict with `detected_type`, `intel_tags`, and optionally `icon` / `power_state`. Follow the shape of the existing functions.
3. If you created a new category file, export its entry point in `decoders/__init__.py`.
4. Wire the signature into the dispatch in `signaltactics.py` so the radar uses it.

### To add a GATT characteristic decoder

Add an entry to `SIG_DECODERS` in `decoders/BT_GATT.py`. For anything beyond a plain string or integer, write a small `decode_*` helper (see the IEEE-11073 temperature and heart-rate decoders for the pattern).

### Style

- Keep decoders pure and side-effect-free: input bytes in, structured dict out.
- No new runtime dependencies without discussion. The project deliberately runs on just `bleak` + `aiohttp`.
- Match the existing formatting. Small, readable functions beat clever ones.

## Using an AI assistant to draft a decoder

A capture plus the prompt in [`docs/ADDING_DECODERS.md`](docs/ADDING_DECODERS.md) will get a capable AI assistant to draft a decoder module for you. Always read and test what it produces before opening a PR.

## Pull requests

- One logical change per PR.
- Say which device(s) you tested against and on which platform.
- If you touched a decoder, include a sample capture (sanitised) in the PR description so reviewers can see what it's decoding.

## Code of conduct

Be kind and be curious. See [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). And keep the project within the spirit of [Responsible Use](README.md#-responsible-use): this is for understanding the radio world, not for tracking people.

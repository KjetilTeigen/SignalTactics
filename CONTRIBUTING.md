# Contributing to SignalTactics

Thank you for helping map the Bluetooth world. This project only works if the community pitches in, so contributions of every size are genuinely welcome, from "here is a weird device I found" all the way to a polished decoder module.

**The deal (AGPL-3.0):** use it, fork it, build on it, but give your improvements back under the same license, including if you host a modified version as a service. Don't take the decoder library, close it up and disappear. Your decoder helps the next person; theirs helps you. That shared library is the real project.

There are three ways to help, in rough order of effort.

## 1. Submit a device capture (no coding needed)

This is the most valuable thing you can do, and it takes two minutes.

1. Capture the device you're curious about. Best, if you can switch it yourself: **record it** while you change it, labelling each change:
   ```bash
   python3 record_device.py <TARGET_ID>      # or RECORD STATES in the web UI; type what it is doing after each change
   ```
   Otherwise a snapshot is fine:
   ```bash
   python raw_ble.py <TARGET_ID>        # quick snapshot
   python ble_interrogator.py           # for a device you can connect to: saves data/gatt/gatt_profile_<ID>.json
   ```
2. [Open a **New device capture** issue](../../issues/new/choose).
3. Attach the recording from `data/recordings/` (it only holds that one device), or paste the terminal output / attach the `gatt_profile_*.json`. Tell us what the device is and what it was *doing* (on, off, sleeping, playing, pairing).

That's it. Someone in the community (or the maintainer) can turn it into a decoder.

**Please scrub anything you consider private before posting.** A capture includes device identifiers. Share captures of your own gear, and feel free to redact the last octets of a MAC address.

## 2. Diff a device's states

Half the fun is figuring out which bytes mean "on" versus "off". The `hex_diff_analyzer.py` tool makes this easy:

```bash
python hex_diff_analyzer.py <TARGET_ID>
```

Now toggle the device: turn the TV on and off, wake the controller, start playing. Watch which bytes change (those are state flags) and which just tick upwards (those are rolling counters). Post your findings in an issue. This is often the key that unlocks a new decoder. The full method, with a worked LG TV example (including how to tell a state byte from a counter), is in [`docs/READING_HEX_CHANGES.md`](docs/READING_HEX_CHANGES.md).

States are what make SignalTactics different, so they are the most valuable thing you can find. When you turn one into a decoder, report it as a `POWER:`, `STATUS:` or `MGMT:` tag so it lands in the STATE column and the events feed (see [Reporting a state](docs/ADDING_DECODERS.md#reporting-a-state-the-important-part)).

## 3. Write or improve a decoder (coding)

All decoders live in `decoders/`, in two files:

| File | Covers |
| :--- | :--- |
| `passive.py` | **Everything decoded from what devices broadcast.** Built-in decoders at the top (Apple Continuity, LG and Samsung TVs, Sony, Meta, Google, Aruba, Classic properties), and the **community decoders** section at the bottom, where new devices go. |
| `BT_GATT.py` | Active GATT characteristics read after connecting (battery, temperature, heart rate, device info). |

`registry.py` is only the plumbing (the `@passive_decoder` decorator and the `mfg_payload()` helper); you never need to change it.

### To add a passive decoder

1. Open `decoders/passive.py` and scroll to **COMMUNITY DECODERS** at the bottom.
2. For a plain "company ID -> name and icon", add one `brand(...)` line in the matching group. When you need logic, write a small function tagged with `@passive_decoder(company_id="XXXX")`: it receives a `ctx` dict and mutates it in place (`ctx["detected_type"]`, `ctx["icon"]`, `ctx["ble_class"]`, and append to `ctx["intel"]`). Read the payload bytes with `mfg_payload(ctx, "XXXX")`.
3. Credit yourself: every decoder names who reverse-engineered it. Put `Contributed by: @your-github-handle` in your function's docstring, or end your `brand()` line with `# @your-github-handle`. The test suite (`python3 -m unittest discover -s tests`) checks that every decoder carries a credit. Your commits show up on GitHub's contributor list as well.
4. That's it, the scanner picks it up automatically. No core changes needed. One decoder per pull request keeps reviews quick and merges conflict-free.

See [`docs/ADDING_DECODERS.md`](docs/ADDING_DECODERS.md) for the full field reference, and [`docs/DECODER_SOURCES.md`](docs/DECODER_SOURCES.md) for public projects and databases to learn from.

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

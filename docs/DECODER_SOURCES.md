# Public Decoder Sources

A curated list of public projects, databases and research we can learn from to
grow the SignalTactics decoder library. Use these for reference and inspiration.

**Licensing matters.** SignalTactics is AGPL-3.0. You may port code from a
GPL-3.0 or AGPL-3.0 project, or from a permissive one (MIT/BSD/Apache-2.0), into
ours, with attribution; the result stays AGPL-3.0. You may **not** copy code from
a GPL-2.0-only project into this one (GPL-2.0-only is incompatible). Protocol *facts* and data
formats are not copyrightable, so you can always implement a documented format
yourself from scratch, whatever the reference's license. When in doubt, describe
the format in a PR and write a clean implementation.

---

## Device decoder libraries

### Theengs Decoder
- https://github.com/theengs/decoder
- **License: GPL-3.0** (compatible, can be ported with attribution).
- A mature, portable library that decodes BLE advertisements for 100+ consumer
  devices (Xiaomi, Govee, Inkbird, QingPing, ThermoBeacon, RuuviTag and more).
  Devices are described in a compact JSON format, which is a great model for how
  a scalable decoder library can be structured. The single best reference for
  which devices broadcast what, and how to lay out a growing library.

### bthome-ble
- https://github.com/Bluetooth-Devices/bthome-ble (PyPI: `bthome-ble`)
- **License: permissive (MIT-style), GPL-compatible.**
- Python parser for the BTHome format, the open sensor-broadcast standard used
  by Shelly BLU, b-parasite, and PVVX/ATC thermometer firmware. Supports v1 and
  v2. Clean reference for a well-specified, open format.

### ATC_MiThermometer
- https://github.com/matthias-bs/ATC_MiThermometer
- **License: MIT** (GPL-compatible).
- Focused decoder for the very common Xiaomi/Mijia thermometers (ATC / PVVX
  "custom" advertisement formats). A good first external device to support.

---

## Standards and reference data

### BTHome
- https://bthome.io
- Open standard for broadcasting sensor data and button presses over BLE. Fully
  documented object-ID format, so you can implement it cleanly from the spec.
  Supporting BTHome in one decoder instantly unlocks many DIY and commercial
  sensors at once. High value target for us.

### Nordic Bluetooth Numbers Database
- https://github.com/NordicSemiconductor/bluetooth-numbers-database
- Python wrapper: https://github.com/koenvervloesem/bluetooth-numbers
- The authoritative, community-maintained mirror of Bluetooth SIG assigned
  numbers: ~4000 company IDs plus service/characteristic UUIDs, as plain JSON.
  This is how we can expand `MFG_DICT` and the UUID tables far beyond the
  handful we ship today. (It even lists `0x0499` = Ruuvi Innovations, our
  registry example.)

---

## Apple Continuity research

Apple devices (iPhone, Watch, AirPods, AirTag, Find My) use the proprietary
Continuity protocol in their `0x004C` advertisements. It has been extensively
reverse-engineered in public:

- **furiousMAC / continuity** - https://github.com/furiousMAC/continuity -
  message types and a Wireshark dissector. **License: GPL-2.0-only**, so treat
  it as a *format reference only*; implement cleanly, do not copy its code into
  this GPL-3.0 project.
- **"Handoff All Your Privacy"** (Martin et al., PoPETs 2019) -
  https://arxiv.org/abs/1904.10600 - the academic paper that first documented
  the Continuity message formats and the privacy leakage. Facts from a paper are
  free to implement.

These explain the message-type prefixes our inline Apple decoder already uses
(AirDrop, Nearby, Find My, etc.) and document many more fields we could add.

---

## How to use these

1. Pick a device or format from above that you own or care about.
2. Capture it (`raw_ble.py` / `ble_interrogator.py`).
3. Cross-check the capture against the reference to understand the bytes.
4. Implement a clean decoder in `decoders/` using our registry (see
   [`ADDING_DECODERS.md`](ADDING_DECODERS.md)) and open a PR.

If you port or adapt anything from a compatible-licensed project, credit it in
your PR and in a comment, and keep this project GPL-3.0.

<div align="center">

# 📡 SignalTactics

### Scan the Bluetooth spectrum the way you scan Wi-Fi.

**A community radar for the devices around you.**

<img src="docs/img/demo-states.png" alt="SignalTactics list view: devices grouped by type, a STATE column with decoded states, and an events feed of state changes" width="100%">

<sub>Demo data. Every device, name and address in these pictures is invented: never commit a real scan of a shared space.</sub>

</div>

---

SignalTactics listens to the Bluetooth / BLE advertisements constantly flying through the air around you and turns them into a live radar you can read in your browser. Where a Wi-Fi scanner shows you access points and clients, SignalTactics shows you *everything else*: your TV, your watch, your headphones, your game console, your neighbour's fitness tracker, the GPS collar on your cat.

Most of these devices are shouting useful information into the air for free. They just do it in raw hex that nobody bothers to decode. SignalTactics decodes it, so you can answer the fun questions:

- 📺 **Did I leave the TV on?** (LG webOS TVs broadcast their real power state.)
- ⌚ **Where did I put my Apple Watch?** (Apple Continuity + Find My beacons.)
- 🐈 **Where's the cat?** (Pet GPS collars advertise battery, firmware and a beacon.)
- 🎮 **Is the PS5 in rest mode or is someone actually playing?**
- 🎧 **Which earbuds are these, and are they paired to something right now?**

The scanner is still a bit crude and under active development, but it already works and it's genuinely fun. This repo exists so the whole community can help us map the Bluetooth world: every device you decode makes the radar smarter for everyone.

> ⚠️ **This is a passive listening tool for learning, inventory and curiosity.** Please read [Responsible Use](#-responsible-use) before you point it at the world. Don't use it to track people.

---

## ✨ What it does

- **Live web radar.** A browser dashboard (`http://localhost:8080`) that plots devices by signal strength, with Kalman-smoothed, auto-scaling distance rings and zoom controls. (Distance from RSSI is approximate: it depends on each device's transmit power, so a low-power beacon like a TV in deep standby reads as farther than it really is.)
- **Two scan engines:**
  - **LIVE** - standard active/passive scanning (works on Windows, macOS and Linux via [Bleak](https://github.com/hbldh/bleak)).
  - **GHOST** - raw, bare-metal passive HCI sniffing on Linux (nothing is transmitted; you are a pure receiver). Great for a WLAN Pi. It listens 100% of the time, reassembles long extended advertisements, and also scans the **Coded PHY** (BLE "long range") when the adapter supports it, so it hears long-range devices most scanners never see. Those are tagged `PHY: CODED (LONG RANGE)`.
- **A modular decoder library** (`decoders/`) that turns manufacturer payloads and GATT characteristics into human-readable intel: power states, beacon types, battery %, firmware revisions, temperatures, heart rate and more.
- **Vendor identification** from the IEEE OUI database.
- **Deep interrogation.** Connect to a target and map its full GATT tree. The web UI reads only standard public characteristics (name, battery, model, serial, firmware, manufacturer) and lists every vendor characteristic without reading it, because reading a protected one makes the operating system start pairing on its own (you would get a pairing prompt, as a Flipper Zero shows). Connecting is still an active, visible act. `ble_interrogator.py` reads everything and wiretaps notifications, for your own devices.
- **Watchlist alerts.** A Flipper Zero, or a Find My device in separated mode, gets its own red line in the Events feed when it shows up, and again if it comes back after 10 minutes away.
- **Automatic capture + replay.** Every device snapshot (with its decoded state) and every state change is saved to daily files under `data/` as you scan, and can be replayed in the UI later. See [Where your files land](#-where-your-files-land).
- **Bluetooth Classic and BLE.** On Linux, LIVE mode hears both. See [what each mode hears](#-classic-and-ble-what-each-mode-hears).

## 🧠 What makes it different: it knows what devices are *doing*

Most Bluetooth scanners stop at a list: an address, a name, a signal. SignalTactics decodes **behaviour**. For every device family we have reverse-engineered, it tracks a small state machine from the bytes the device is already broadcasting, without connecting to it:

| Device | States it reports |
| :--- | :--- |
| LG webOS TV | `ON` · `STANDBY (Ready)` · `DEEP STANDBY` |
| Samsung TV | `SCREEN ON / ACTIVE` · `ART MODE / STANDBY` · `STANDBY / SCREEN OFF` · `IDLE / BACKGROUND` · `DEEP SLEEP (SOC OFF)` |
| Android TV / Google Cast box | `AWAKE / CAST READY` (goes silent when it sleeps) |
| iPhone / iPad | `PHONE: UNLOCKED` · `PHONE: LOCKED` (learned per key period from an app on screen) · `APP IN FOREGROUND` · `MOBILE DATA: ON / OFF` |
| Apple Watch | `ON WRIST / UNLOCKED` · `OFF WRIST / LOCKED` |
| AirTag / Find My accessory | `FINDMY OFFLINE BEACON` (separated from its owner) |
| Meta Quest | `IN USE / ACTIVE` · `OFF FACE / ASLEEP` |
| Aruba AOS10 access point | `MGMT: PRODUCTION` · `MGMT: CONSOLE ACTIVE` |

What you get from that:

- **A STATE column**, colour coded by meaning: green is on or in use, amber is standby, grey is asleep, off or not worn, red is worth a look (a tracker separated from its owner, a Flipper Zero).
- **A sticky state.** A device that skips the state bytes in one packet keeps its last known state instead of flickering.
- **An events feed of transitions**, such as `Living Room TV: STANDBY (Ready) -> ON` or `Demo Watch: OFF WRIST / LOCKED -> ON WRIST / UNLOCKED`, with a timestamp, so you can see *when* the TV was switched on or the headset was taken off.
- **State search:** `is:on`, `is:standby`, `is:off`, `is:stateful`, or `type:tv is:standby` for "which TVs were left in standby".

<img src="docs/img/demo-radar.png" alt="SignalTactics radar view with the events feed and the grouped device list" width="100%">

### What you see here that a typical scanner app does not show you

| | Typical scanner app | SignalTactics |
| :--- | :--- | :--- |
| What a device *is* | address, name, vendor | plus a decoded device type, kept even when later packets are anonymous |
| What a device is *doing* | no | a decoded state (on, standby, worn, separated from its owner, ...) |
| When it changed | no | every transition, timestamped, live and on disk |
| History | usually just the current list | daily snapshots with state, plus an event log, replayable in the UI |
| Listening without transmitting | usually not an option | GHOST mode on Linux: raw HCI, receive-only, extended advertising |
| Raw bytes for reverse engineering | sometimes | manufacturer and service data on every device, a live byte-diff tool, and a GATT walker that exports a profile you can turn into a decoder |
| Who decides what gets decoded | the vendor | everyone: the decoder library is open and one pull request away |

Every new state machine makes the state table longer, and that is where you come in: if you can make a device change its state on demand (turn it on and off, put it on and take it off), you can decode it. See [Help us map the world](#-help-us-map-the-world-contributing).

## 🧰 What's in the box

| File | What it is |
| :--- | :--- |
| `signaltactics.py` | The main event: async web server, LIVE/GHOST scanner and deep interrogator. |
| `ui_template.html` | The radar web UI (edit this to change the look, no Python needed). |
| `st_config.py` | Constants, config, manufacturer IDs and UUID tables. |
| `st_vendor.py` | Vendor identification (IEEE OUI database + overrides). |
| `st_utils.py` | Small pure helpers: RSSI smoothing, distance, UUID/class parsing. |
| `st_classic.py` | Bluetooth Classic inquiry for macOS (IOBluetooth) and Windows (Win32 Bluetooth API), plus the Class of Device decoder shared by all platforms. |
| `ble_interrogator.py` | Standalone cross-platform GATT deep enumerator + live stream wiretapper. Exports a JSON profile per target. |
| `raw_ble.py` | 12-second one-shot snapshot dumper (Classic + BLE on Linux, BLE on macOS and Windows). The quickest way to grab a raw capture. |
| `record_device.py` | **The state recorder (CLI).** Record one device while you change it (on, off, worn, open...), label each change, and get a byte-by-byte analysis: state bytes, event counters, flag bits, noise, plus a drafted decoder. Also in the web UI as RECORD STATES. |
| `st_recorder.py` | The recorder and analyzer engine shared by the CLI and the web UI. |
| `hex_diff_analyzer.py` | Live byte-by-byte viewer of a device's advertisements, for watching rather than recording. |
| `decoders/passive.py` | **The decoder library**: everything decoded from what devices broadcast. Built-in decoders at the top, the **community decoders** section at the bottom is where new devices go, each credited to whoever contributed it. This is where the magic (and your contributions) live. |
| `decoders/BT_GATT.py` | Active decoding: what you read from a device after connecting (battery, firmware, temperature, heart rate, ...). |
| `decoders/registry.py` | Plumbing only: the `@passive_decoder` decorator and the `mfg_payload()` helper. |
| `data/` | Created on first run. Everything the tools save lands here (not in git). |
| `docs/` | Reverse-engineering notes, a guide to adding decoders, and public decoder sources. |

## 📡 Classic and BLE: what each mode hears

Bluetooth has two radios in one: **BLE** (Low Energy: trackers, watches, TVs, sensors, most of what is around you today) and **Classic** (BR/EDR: older headsets, car kits, speakers, file transfer). They are discovered differently: BLE devices broadcast advertisements anyone can hear, while a Classic device only reveals itself when you *ask* (an inquiry) and it is set to discoverable.

| Mode | Platform | BLE | Classic (BR/EDR) | Transmits? |
| :--- | :--- | :---: | :---: | :--- |
| **LIVE** | Linux / WLAN Pi (BlueZ) | ✅ | ✅ | Yes: scan requests, and inquiries for Classic (BlueZ interleaves both) |
| **LIVE** | macOS, Windows | ✅ | During ACTIVE BURST | Yes: scan requests, plus a Classic inquiry during ACTIVE BURST (IOBluetooth on macOS, the Windows Bluetooth API on Windows) |
| **GHOST** | Linux / WLAN Pi | ✅ | - | **No.** Receive-only by design, and Classic discovery needs a transmitted inquiry |
| `raw_ble.py` | any | ✅ | Linux only | Same as LIVE |

Notes:

- Classic devices only answer an inquiry while they are **discoverable**, which for most phones and headsets means in pairing mode. When BlueZ reports a Class of Device for a Classic device, it is decoded (phone, audio, computer, ...).
- Bleak (the scanning library) is BLE-only on macOS and Windows, so SignalTactics runs the Classic inquiry itself there (`st_classic.py`), only while ACTIVE BURST is running. Windows reports no signal strength for Classic devices, so they show without a distance and are tagged `NO RSSI`. This is new: please report how it works on your machine.
- Classic devices are tagged `BT CLASSIC`, typed from their Class of Device (Smartphone, Headset, Car Audio, Laptop, Wristwatch, ...) on every platform, and found with `is:classic`.
- **One device, both radios.** When a Classic device is also seen over BLE, it is merged into that BLE entry and tagged `CLASSIC ADDR: <address>` instead of showing up twice. The link is made when the BLE advertisement carries the Classic address (Samsung TVs do), or when exactly one BLE device advertises the very same name (macOS hides BLE addresses, so the name is often all both sides share). Two devices with the same name are never merged.
- Want to see both? Run **LIVE** on Linux, or press ACTIVE BURST on any platform. Want to be silent? Run **GHOST**, and accept that you will see BLE only.

## 📻 What ACTIVE BURST transmits (and why GHOST wins)

**ACTIVE BURST** makes the scanner transmit for 15 seconds to catch what passive listening cannot: device names that only come back in a scan response, and Bluetooth Classic devices, which only answer an inquiry.

- **BLE scan requests** on the three advertising channels (2402, 2426 and 2480 MHz).
- **A Classic inquiry**: short ID packets hopping across 32 of the 79 Classic channels, spread over the whole 2.4 GHz band. On Linux BlueZ runs it, on macOS and Windows SignalTactics does.

Scanning is not a well-behaved Bluetooth connection. A connected Bluetooth link uses **adaptive frequency hopping** (AFH) to stay out of the way of Wi-Fi. Inquiry and scanning do not: the radio jumps between channels across the band at **full power**, right on top of your Wi-Fi channels. On a spectrum analyzer it is unmistakable, and close to a 2.4 GHz access point or client it can trigger **energy detect** on the Wi-Fi radio, which then holds off transmitting and gets slower.

<!-- Spectrum analyzer picture of an ACTIVE BURST goes here.
     Save it as docs/img/burst-spectrum.png, then remove these comment markers:
<img src="docs/img/burst-spectrum.png" alt="Spectrum analyzer view of a Bluetooth scan and inquiry hopping across the 2.4 GHz band" width="100%">
-->

📺 Watch it happen: [Bluetooth makes your Wi-Fi slow - Why?](https://www.youtube.com/watch?v=Rsj8Z9T7pAM), a spectrum analyzer and iperf3 showing what Bluetooth scanning does to Wi-Fi throughput.

That is why **GHOST mode is the right choice for an always-on sensor**, especially in a hospital, an office or anywhere Wi-Fi matters: it is a pure receiver on raw HCI and transmits nothing at all. Use ACTIVE BURST deliberately, for a short look, and keep it away from 2.4 GHz radios you care about. The button carries the same warning in the UI.

## 💾 Where your files land

Everything is saved automatically while the scanner runs, in one folder: `data/` next to the code. Set `SIGNALTACTICS_DATA=/some/path` to put it somewhere else (an SD card, a USB disk). The startup banner prints the folder in use.

| What | When | Where |
| :--- | :--- | :--- |
| Device snapshots: every field, decoded type, state and tags, signal history | Automatically, every 60 s, for each device with new data. New file every day | `data/captures/capture_YYYY-MM-DD.jsonl` |
| Events: every state transition and proximity hit | Automatically, the moment it happens | `data/captures/events_YYYY-MM-DD.jsonl` |
| GATT profile of one device | When `ble_interrogator.py` finishes and you choose to save | `data/gatt/gatt_profile_<id>.json` |
| Deep Interrogate results (web UI) | Shown in the device panel, and saved with the device in the next snapshot | inside `capture_YYYY-MM-DD.jsonl` (`gatt_data`) |
| Radar state (EXPORT button) | When you click it | your browser's Downloads folder, `SignalTactics_<host>_State_<time>.json` |
| IEEE vendor database | Downloaded once on first run | `data/oui.csv` |
| `raw_ble.py`, `hex_diff_analyzer.py` | Print to the terminal only | add `> myfile.txt` if you want a file |

**LOAD** in the sidebar opens a `capture_*.jsonl` or an exported `*_State_*.json` in replay mode. The engine controls become a replay bar with the capture's start and end time, a scrubber, play/pause and a speed selector (Instant, 60x, 10x, 1x), and the radar is switched off so the list scales to thousands of devices. Each replayed record is re-run through the current decoders, including drop-in modules in `decoders/private/`, so decoders added after a capture was recorded still apply. The stats strip shows how many devices were decoded, and its tiles filter the list (for example `is:undecoded` lists every device no decoder recognises yet). Replayed data is never written back to the capture log. One JSON object per line means every file opens in any text editor, `jq`, Python or a spreadsheet.

> 🔒 `data/` is in `.gitignore` on purpose. Captures contain **other people's devices**: never commit or post a raw capture of a shared space. When you share a capture for a decoder, filter it down to your own device first.

## 🖥️ Platform support

| Platform | LIVE scan | GHOST raw HCI | Notes |
| :--- | :---: | :---: | :--- |
| **Windows** | ✅ | - | Tested. |
| **Linux / WLAN Pi** | ✅ | ✅ | Tested and working on a WLAN Pi with an Intel BE200. The intended "always-on sensor" home; GHOST mode is Linux-only. |
| **macOS** | ✅ | - | Tested and working (via CoreBluetooth; GHOST auto-falls back to LIVE). |

> **Status, honestly:** Tested and running on **Windows, macOS and a WLAN Pi** (Intel BE200). Install the requirements and it just works. Running it on other hardware or Bluetooth adapters? Please test it and open an issue with how it went, good or bad, so we can add it to this table.

## 🚀 Quick start

```bash
# 1. Clone
git clone https://github.com/KjetilTeigen/SignalTactics.git
cd SignalTactics

# 2. (Recommended) virtual environment
python3 -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the radar
python signaltactics.py
```

Then open **http://localhost:8080** in your browser. That's it: devices should start appearing within a few seconds, and everything is saved to `data/` as you go.

**macOS:** grant Bluetooth permission to your terminal app first (System Settings → Privacy & Security → Bluetooth).

**Linux GHOST mode:** at start it prints the scan mode the adapter accepted, for example `GHOST hci0: 1M + Coded PHY (long range)`, and shows it in the status bar. Adapters without Coded PHY fall back to `1M PHY, listening 100%` on their own; set `SIGNALTACTICS_GHOST_CODED=0` to force 1M only (it then gets the radio full time instead of sharing it with Coded). Raw HCI sockets need privileges. Either run with `sudo`, or grant the capability once:
```bash
sudo setcap 'cap_net_raw,cap_net_admin+eip' $(readlink -f $(which python3))
```

### Just want a quick look without the web UI?

```bash
python raw_ble.py                 # dump everything nearby for 12 seconds
python raw_ble.py AA:BB:CC:DD:EE:FF   # ...or just one target
python ble_interrogator.py        # pick a target and deep-interrogate it
```

## 🔎 Finding things fast

The device list is grouped by type (Trackers, TVs, Wearables, Audio, Phones, Computers, Sensors...) with live counts and a "best signal / nearest" summary per group. The noisy groups, rotating Apple addresses and fully anonymous devices, start collapsed, so a crowded room stays readable. Click a group header to fold it, click legend entries to filter (multi-select), and lock any device to pin it at the top with its full telemetry.

The search box understands a small query language. Press `/` to jump to it and `Esc` to clear:

| Query | Finds |
| :--- | :--- |
| `living tv` | every word must match somewhere in the device |
| `type:tv`, `type:audio\|wearable` | by category; `\|` means "or" |
| `vendor:sony`, `name:"iphone"`, `mfg:004c` | by field (name, mac, vendor, mfg, uuid) |
| `intel:"power on"`, `intel:wrist` | by decoded state |
| `rssi>-70`, `dist<2`, `seen<30` | by signal, distance, or seconds since last heard |
| `is:new`, `is:near`, `is:named`, `is:classic`, `is:longrange`, `-is:anon` | by flag; a leading `-` excludes |
| `is:on`, `is:standby`, `is:off`, `is:stateful` | by decoded state (`is:stateful` = any device with a state) |

The **Events** panel can be hidden with its Hide button; it keeps recording, and the button counts what arrived meanwhile (red if a watchlist alert came in).

**Hide anonymous** drops rotating and unidentifiable addresses, **Hide stale** drops anything not heard for 60 seconds, and **Details** shows the raw telemetry (manufacturer data, UUIDs, service data) on every row. Group by type, by vendor, or not at all. Click **Hide radar** for a full-width list with extra columns (type, decoded state, last heard, first seen) and live session statistics: devices heard right now, new in the last five minutes, and every address and named device seen this session. Your view settings are remembered in the browser.

## 🔬 How the decoding works

A Bluetooth device gives away information two ways, and SignalTactics reads both:

1. **Passively, in its advertisements.** Manufacturers stuff a "company ID" and a blob of bytes into every broadcast. Those bytes encode state: an LG TV's power mode, an Apple device's current activity, a controller's pairing beacon. `decoders/passive.py` translates them: the built-in decoders at the top, the community decoders at the bottom.
2. **Actively, over GATT.** If you connect (Deep Interrogate), many devices expose standard characteristics: battery level, model number, firmware revision, temperature, heart rate. `decoders/BT_GATT.py` decodes those. The Interrogator is the main tool for reverse-engineering a new device: read its GATT, diff its advertisements, then turn what you learn into a decoder.

See [`docs/DEVICE_SIGNATURES.md`](docs/DEVICE_SIGNATURES.md) for worked examples of real devices we've already reverse-engineered.

## 🤝 Help us map the world (contributing)

**This is the whole point of the repo.** Every Bluetooth device is a little puzzle, and there are millions of them. The more people decode, the better the radar gets for everybody.

You can help even if you don't write code:

- **Found a device we can't identify?** Run `python raw_ble.py <its-id>` (or `ble_interrogator.py`), then [open a "New device capture" issue](../../issues/new/choose) and paste the output. Someone will help decode it.
- **Decoded something yourself?** Add it to the community decoders in `decoders/passive.py` (or a GATT characteristic to `decoders/BT_GATT.py`) and open a pull request.
- **Tested a platform?** Tell us how it went.
- **Can you switch a device yourself?** Record it: lock it in the UI and press **RECORD STATES**, or run `python3 record_device.py <id>`. Change it a few times, type what it is doing after each change (any word, a few seconds late is fine), and the analysis tells you which bytes carry the state and drafts the decoder. [`docs/READING_HEX_CHANGES.md`](docs/READING_HEX_CHANGES.md) explains it, with a real LG TV example. The recording only holds that one device, so you can attach it to an issue.

Adding a decoder is drop-in: write a small function in the **community decoders** section at the bottom of `decoders/passive.py`, tag it with `@passive_decoder`, put `Contributed by: @your-github-handle` in its docstring, done. One file means one place to look for every device, and your name stays next to your work. Full details, a copy-paste AI prompt, and a list of public decoder sources to learn from are in [`CONTRIBUTING.md`](CONTRIBUTING.md), [`docs/ADDING_DECODERS.md`](docs/ADDING_DECODERS.md) and [`docs/DECODER_SOURCES.md`](docs/DECODER_SOURCES.md).

## 🔄 Please contribute back (don't just take it)

This project is free and open under the AGPL-3.0 for one reason: so the decoder
library grows for everyone. The deal is simple and, under the license, binding:

- **Use it, fork it, build on it, learn from it.** All encouraged.
- **Anything you ship or host must stay open** under the same AGPL-3.0, source
  included. Hosting a modified version counts, that is what AGPL adds over plain
  GPL. Nobody gets to close it up and sell it as their own. Your decoder helps
  the next person find their cat, and theirs helps you.
- **Don't take the decoder library, close it up, and disappear.** That breaks the
  license and, honestly, the spirit of the thing.
- **Credit the project** if you reuse meaningful parts of it.

Decoded a device? Open a pull request. Every signature you add makes the radar
smarter for the whole community. That shared library is the real project; the
code is just the engine that runs it.

## ⚖️ Responsible use

Bluetooth advertisements are public radio: receiving them is passive and, in most places, perfectly legal, the same as a Wi-Fi scanner seeing SSIDs. But a tool that identifies and locates devices can be misused, so some ground rules:

- **Don't track people.** Decode *your own* devices and the ambient environment. Don't use this to follow, profile or surveil a person.
- **Modern phones and watches randomise their MAC addresses** specifically to prevent tracking. Respect that, don't try to defeat it to follow someone.
- **Scan where you have the right to.** Your home and your own gear are fair game. Other people's private spaces are not.
- **Check your local law.** Radio and privacy rules vary by country.

This project is for curiosity, home automation, device inventory and learning how the invisible radio world around us actually works. Please keep it that way.

## 🗺️ Roadmap

- [x] Split the monolith into modules (`st_config`, `st_vendor`, `st_utils`, `ui_template.html`)
- [x] Drop-in decoder registry so new decoders are pluggable
- [x] Auto-detect and show the host (macOS / Windows / WLAN Pi)
- [x] Runs on macOS
- [x] Runs on a WLAN Pi (tested with an Intel BE200)
- [x] Everything saved automatically under `data/`, decoded state and event log included
- [x] All decoders in one library file, community decoders credited inline
- [x] Bluetooth Classic inquiry on macOS and Windows during ACTIVE BURST, Class of Device decoded on every platform (needs real-world reports)
- [x] ACTIVE BURST warns that it transmits, with the spectrum explanation
- [x] State recorder in the UI and as a CLI: label your changes, get state bytes, event counters, flag bits and a drafted decoder
- [ ] Grow the decoder library with community captures (see `docs/DECODER_SOURCES.md`)
- [ ] Decoder test vectors (payload in, expected type and state out) checked automatically on every pull request
- [x] GHOST listens 100% of the time, reassembles fragmented extended advertisements, and scans the Coded PHY (long range) when the adapter supports it (needs WLAN Pi reports)
- [ ] Wireshark export: write GHOST's raw HCI stream as a btsnoop file, filtered to one device
- [ ] nRF Sniffer support as a third engine: follow BLE connections, not just advertisements
- [ ] Classic in GHOST: record inquiry results when BlueZ runs a discovery, without transmitting ourselves
- [ ] Recorder: compare two recordings of the same model, and replay a recording through a drafted decoder
- [ ] Support the BTHome open sensor standard in one decoder
- [x] A "bip bip" proximity finder (audible beep as you get closer to a locked target)
- [x] Auto-scaling radar with zoom controls
- [x] Live event feed (state changes like a TV going on/off, and proximity hits)
- [x] Grouped device list with a query-language search
- [x] Optional radar: a wide list layout with more columns and session statistics
- [x] Device state machines: sticky state per device, colour-coded STATE column, `OLD -> NEW` transition events, `is:on` / `is:off` search
- [ ] State history per device (a timeline of when the TV was on)
- [ ] Save and reload surveys
- [ ] Prettier radar: declutter overlapping blips
- [ ] Optional MQTT / home-automation output ("TV left on" → notification)

## 👤 Authors & credits

Created and maintained by **Kjetil Teigen Hansen (TeigenRF)**.

Built with the help of AI assistants: roughly half of the early groundwork was
done together with Google Gemini, and ongoing development is done with Claude.
Every decoder in the library names who reverse-engineered it, with a
`Contributed by:` line in `decoders/passive.py`, so community contributions
keep their author's name. The decoders and device states shipped so far were
reverse-engineered by Kjetil Teigen Hansen.

## 📄 License

Released under the **GNU Affero General Public License v3.0 (AGPL-3.0)**. See [LICENSE](LICENSE).

AGPL is chosen on purpose, to keep this open. It is the strongest common
copyleft: anyone can read, use, fork and improve SignalTactics, but **nobody can
take it, close the source, and ship it as a proprietary product or hosted
service.** Any distributed or network-hosted derivative must stay open under the
same AGPL-3.0 (plain GPL would leave a loophole for hosted services; AGPL closes
it). Selling an open AGPL version is allowed; selling a closed one is not.
Keeping the decoder library open for everyone is the whole point.

Copyright (C) 2026 Kjetil Teigen Hansen (TeigenRF).

---

<div align="center">
<sub>SignalTactics is an independent hobby project and is not affiliated with or endorsed by Apple, LG, Sony, Meta, or any other manufacturer named here. All trademarks belong to their respective owners.</sub>
</div>

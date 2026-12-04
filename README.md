<div align="center">

# 📡 SignalTactics

### Scan the Bluetooth spectrum the way you scan Wi-Fi.

**A community radar for the devices around you.**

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

- **Live web radar.** A browser dashboard (`http://localhost:8080`) that plots devices by signal strength, with distance estimates smoothed by a Kalman filter.
- **Two scan engines:**
  - **LIVE** - standard active/passive scanning (works on Windows, macOS and Linux via [Bleak](https://github.com/hbldh/bleak)).
  - **GHOST** - raw, bare-metal passive HCI sniffing on Linux (nothing is transmitted; you are a pure receiver). Great for a WLAN Pi.
- **A modular decoder library** (`decoders/`) that turns manufacturer payloads and GATT characteristics into human-readable intel: power states, beacon types, battery %, firmware revisions, temperatures, heart rate and more.
- **Vendor identification** from the IEEE OUI database.
- **Deep interrogation.** Safely connect to a target, walk its full GATT tree, read characteristics and wiretap live notifications, without triggering pairing prompts.
- **Capture + replay.** Everything is logged to daily JSONL files you can export, share and replay later.

## 🧰 What's in the box

| File | What it is |
| :--- | :--- |
| `signaltactics.py` | The main event: async web server, radar UI, LIVE/GHOST scanner and deep interrogator. |
| `ble_interrogator.py` | Standalone cross-platform GATT deep enumerator + live stream wiretapper. Exports a JSON profile per target. |
| `raw_ble.py` | 12-second one-shot snapshot dumper (Classic + BLE). The quickest way to grab a raw capture. |
| `hex_diff_analyzer.py` | Real-time byte-by-byte diff of a device's advertisements. Toggle a device ON/OFF and watch which bytes change. |
| `decoders/` | The community decoder library. This is where the magic (and your contributions) live. |
| `docs/` | Reverse-engineering notes and a guide to writing new decoders. |

## 🖥️ Platform support

| Platform | LIVE scan | GHOST raw HCI | Notes |
| :--- | :---: | :---: | :--- |
| **Windows** | ✅ | - | Primary tested platform today. |
| **Linux / WLAN Pi** | ✅ | ✅ | The intended "always-on sensor" home. GHOST mode is Linux-only. |
| **macOS** | ✅ | - | Supported through CoreBluetooth; GHOST auto-falls back to LIVE. Not yet tested on Apple Silicon, help wanted. |

> **Status, honestly:** Windows is where this build gets the most testing. The WLAN Pi and macOS paths are implemented but not fully shaken out yet. If you run it on either, please open an issue with how it went, good or bad.

## 🚀 Quick start

```bash
# 1. Clone
git clone <your-repo-url> signaltactics
cd signaltactics

# 2. (Recommended) virtual environment
python3 -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the radar
python signaltactics.py
```

Then open **http://localhost:8080** in your browser. That's it: devices should start appearing within a few seconds.

**macOS:** grant Bluetooth permission to your terminal app first (System Settings → Privacy & Security → Bluetooth).

**Linux GHOST mode:** raw HCI sockets need privileges. Either run with `sudo`, or grant the capability once:
```bash
sudo setcap 'cap_net_raw,cap_net_admin+eip' $(readlink -f $(which python3))
```

### Just want a quick look without the web UI?

```bash
python raw_ble.py                 # dump everything nearby for 12 seconds
python raw_ble.py AA:BB:CC:DD:EE:FF   # ...or just one target
python ble_interrogator.py        # pick a target and deep-interrogate it
```

## 🔬 How the decoding works

A Bluetooth device gives away information two ways, and SignalTactics reads both:

1. **Passively, in its advertisements.** Manufacturers stuff a "company ID" and a blob of bytes into every broadcast. Those bytes encode state: an LG TV's power mode, an Apple device's current activity, a controller's pairing beacon. The passive decoders (`BT_TVs.py`, `BT_Apple.py`, `BT_Gaming.py`) translate them.
2. **Actively, over GATT.** If you connect, many devices expose standard characteristics: battery level, model number, firmware revision, temperature, heart rate. `BT_GATT.py` decodes those.

See [`docs/DEVICE_SIGNATURES.md`](docs/DEVICE_SIGNATURES.md) for worked examples of real devices we've already reverse-engineered.

## 🤝 Help us map the world (contributing)

**This is the whole point of the repo.** Every Bluetooth device is a little puzzle, and there are millions of them. The more people decode, the better the radar gets for everybody.

You can help even if you don't write code:

- **Found a device we can't identify?** Run `python raw_ble.py <its-id>` (or `ble_interrogator.py`), then [open a "New device capture" issue](../../issues/new/choose) and paste the output. Someone will help decode it.
- **Decoded something yourself?** Add a rule to the right file in `decoders/` and open a pull request.
- **Tested a platform?** Tell us how it went.

Full details, including a copy-paste AI prompt that helps generate decoders from a capture, are in [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`docs/ADDING_DECODERS.md`](docs/ADDING_DECODERS.md).

## ⚖️ Responsible use

Bluetooth advertisements are public radio: receiving them is passive and, in most places, perfectly legal, the same as a Wi-Fi scanner seeing SSIDs. But a tool that identifies and locates devices can be misused, so some ground rules:

- **Don't track people.** Decode *your own* devices and the ambient environment. Don't use this to follow, profile or surveil a person.
- **Modern phones and watches randomise their MAC addresses** specifically to prevent tracking. Respect that, don't try to defeat it to follow someone.
- **Scan where you have the right to.** Your home and your own gear are fair game. Other people's private spaces are not.
- **Check your local law.** Radio and privacy rules vary by country.

This project is for curiosity, home automation, device inventory and learning how the invisible radio world around us actually works. Please keep it that way.

## 🗺️ Roadmap

- [ ] Shake out and document the WLAN Pi deployment path
- [ ] Verify macOS (Apple Silicon) end to end
- [ ] Tidy `signaltactics.py` into smaller modules (it's one big file today)
- [ ] Grow the decoder library with community captures
- [ ] Optional MQTT / home-automation output ("TV left on" → notification)

## 👤 Authors & credits

Created and maintained by **Kjetil Teigen Hansen (TeigenRF)**.

Built with the help of AI assistants: roughly half of the early groundwork was
done together with Google Gemini, and ongoing development is done with Claude.
Community contributors are credited in the git history and release notes.

## 📄 License

Released under the **GNU General Public License v3.0**. See [LICENSE](LICENSE).

In short: you're free to use, study, share and modify this software, but any
distributed derivative must also be open under the GPL-3.0. Keeping the decoder
library open is the whole point.

Copyright (C) 2026 Kjetil Teigen Hansen (TeigenRF).

---

<div align="center">
<sub>SignalTactics is an independent hobby project and is not affiliated with or endorsed by Apple, LG, Sony, Meta, or any other manufacturer named here. All trademarks belong to their respective owners.</sub>
</div>

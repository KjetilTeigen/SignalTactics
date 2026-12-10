# Reverse-Engineered Device Signatures

A growing field guide to Bluetooth / BLE devices we've already decoded. Each
entry shows the identifier that gives a device away, the interesting telemetry,
and what the decoded states mean.

> MAC addresses here are shown as OUI-only (`XX:XX:XX:**:**:**`): the first
> three octets identify the manufacturer and are all a decoder needs. The last
> three octets are unique to a specific unit and are redacted on purpose.
> Please do the same when you contribute captures of your own devices.

---

## LG webOS Smart TV

- **Manufacturer ID:** `0x00C4` (196), LG Electronics
- **Service UUID:** `0xFEB9`, LG Electronics' registered member UUID
- **OUI example:** `20:28:BC:**:**:**` (registered to Visionscape Co., Ltd., most likely the radio module maker)
- **What it tells you:** when it is switched on or off, and on the models with a state signature, the power state itself.

Findings:

- Byte 0 of the manufacturer payload is a **power-event counter**: it steps up by one at every power transition and stays still otherwise (not a rolling uptime counter, as this page used to say). It also counts transitions the TV makes by itself, so its parity does **not** tell on from off: on a 2023 OLED77C35LA, on was odd in one session and even in the next. See the worked example in [READING_HEX_CHANGES.md](READING_HEX_CHANGES.md#worked-example-lg-oled-tv-oled77c35la-2023).
- Bytes `2:5` hold the state signature (table below), confirmed on the 2023 OLED77C35LA with the recorder: `151317` for the whole time it was on. In one earlier, 11 second power-on it never appeared; whether a short power-on skips it is still open.
- The number of advertised service UUIDs collapses from ~7 down to just one (`0xFEB9`) in deep sleep (on the models with the signature).
- While on, the 2023 OLED broadcasts a `0xFC52` service-data packet about every 2.7 s, starting a moment before the state bytes switch. It contains a registered address (`20:28:BC:**:**:**`), most likely its own hardware address. `0xFC52` is not in the public UUID tables we checked; probably a newer LG member UUID.

Decoded states:

| State signature | Service UUIDs | Meaning |
| :--- | :--- | :--- |
| `151317` | A/V UUIDs present | Power **ON** 🟢 |
| `141216` | A/V UUIDs present | Soft standby, ready 🟡 |
| `141216` | `FEB9` only | Deep standby 🔴 |

This is the "did I leave the TV on?" decoder.

---

## Apple devices (Continuity)

- **Manufacturer ID:** `0x004C`
- **What it tells you:** what kind of Apple device it is and, for iPhones,
  part of what the phone is doing right now.

Apple devices put one or more short "Continuity" messages in their
manufacturer data, each as type, length, body. The decoder lists every message
and decodes the clear-text fields (`decoders/apple_continuity.py`).
Starting point: [furiousMAC/continuity](https://github.com/furiousMAC/continuity)
and Celosia & Cunche, "Discontinued Privacy" (PETS 2020); everything below was
re-checked on an iPhone with iOS 27.3.1 by toggling one thing at a time.

| Type | Message | Decoded |
| :--- | :--- | :--- |
| `01` | Overflow area | which background-app bits are set (see below) |
| `05` | AirDrop | presence |
| `07` | Proximity Pairing (AirPods / Beats) | model and battery when not encrypted |
| `09` | AirPlay Target | IPv4 address, port, flags and seed (raw) |
| `0C` | Handoff | sequence number (steps on app switches, lock and unlock) |
| `0F` | Nearby Action | action type, including `0x33` Share sheet / AirDrop ready |
| `10` | Nearby Info | Wi-Fi, mobile data, lock state (learned) |
| `12` | Find My | separated-mode beacon vs. short owner form |
| `16` | undocumented | shown raw; 8 bytes, first byte `00`, also sent next to AirPlay Target |
| `1C` | undocumented | shown raw; 9 bytes, first byte `29` |

**AirPlay Target details.** Body: flags (1 byte), seed (1 byte), the
receiver's IPv4 address (4 bytes) and, in the 8-byte form, its AirPlay port
(2 bytes, big endian, 7000). An Apple TV and a MacBook Pro both send the
8-byte form with flags `0x13`, each followed by type `0x16`, so the message
does not tell them apart; the seed differs per device. A 6-byte form with
flags `0x02` and no port is sent by other receivers. Flags and seed are shown
raw (`AIRPLAY RAW`).

A marked MacBook Pro recording (each change repeated twice) shows:

| Action | Advertisement | State shown |
| :--- | :--- | :--- |
| Wi-Fi off | 1-byte `0x09` (flags `0x80`, no address) for a few seconds, then only type `0x16` | `STATUS: OFF NETWORK` (kept while only `0x16` is sent) |
| Wi-Fi on | full 8-byte form again, seed raised by 2 | `STATUS: AIRPLAY READY` |
| Screen lock / unlock | no change | none |
| AirDrop off | no change in this message | none |

Closing the lid stops advertising. On every wake (three lid cycles) the Mac
comes back with a new random address and a new type `0x16` body, while the
AirPlay address, port, flags and seed stay the same; the `0x16` body does not
change while the address stays.

**Following a receiver across addresses.** When a new address sends an
AirPlay address and port that an address which has since gone quiet sent
before, the scanner treats it as the same receiver: the new row gets
`SAME AIRPLAY TARGET AS <old address>`, keeps an identity read by Deep
Interrogate, a locked target in the UI moves to it, and a running recording
continues on it. If the old address sends again afterwards, the two are
different receivers (the same private IP on two networks): the link is undone
and that address is not linked again in the session.

**Nearby Info details.** With the 3-byte tag present (data flag `0x10`), data
flags `0x02` and `0x01` each add one byte after the tag, shown raw as
`EXTRA`. When both are set, the byte seen alone with `0x02` comes first; the
`0x01` byte has ended in hex `8` on every device seen so far. Their meaning is
not yet known. Wi-Fi and mobile data are only decoded from the tagged form:
a 2-byte Nearby Info (status and flags only) claims neither.

**Names sent by apps.** An app on screen that advertises its own service UUID
can put a local name in the same packet: Spotify sends `4`, the same on iPhone
and iPad, and only in its own packets. The scanner never uses such a name as
the device name.

**Tx power.** The advertised Tx power level is not fixed per device: one iPad
sent 17 dBm and later 3 dBm. It is shown as a value only and does not name a
device type.

**Device family from passive states.** Without a Deep Interrogate, a row
gets a family from what the device itself decoded, and keeps it:

| Seen | Shown as | Note |
| :--- | :--- | :--- |
| `MOBILE DATA: ON` | `iPhone` | a cellular iPad would match too; they are rare |
| Nearby Info status with both bits `0x30` set | `iPhone` | every iPhone so far, no iPad, Mac or Apple TV (see below) |
| learned lock state or an app on screen | `iPhone / iPad` | both behave the same so far |
| no iPhone status bits, data flag `0x01` set, never mobile data | `Mac` | one Mac so far (two key periods); no iPad or Apple TV set `0x01` |
| AirPlay Target, 8-byte form, flags `0x13` | `Mac / Apple TV` | sent alike by a MacBook Pro and an Apple TV |

Apple Watch keeps its own states. Anything else stays `Apple Device`.

Nearby Info status byte by device, checked against Deep Interrogate model
numbers (bits `0x30` mark the iPhones; bit `0x08` is the lock bit described
below, its meaning learned per device):

| Device | Status values seen | Flags seen | Tx power seen (dBm) |
| :--- | :--- | :--- | :--- |
| iPhone (3 or more devices) | `33` `3B` `3E` `30` `7F` | `1C` `1D` `1E` `1F` | 0, 7, 8, 12 |
| iPad | `06` `4E` `42` `0D` | `1C` | 3, 17 |
| Mac | `0E` `08` | `1D` | 2 |
| Apple TV | `03` | `14` | 12 |

Data flag `0x01` (extra byte) appears on iPhones and Macs alike, so it only
points to a Mac once the status bits rule out an iPhone; a Mac has no
cellular and never sets the mobile-data flag `0x02`. Tx power varies too much
to name a family. A stronger family replaces a weaker one on the same row
(iPhone over Mac or iPhone / iPad, those over Mac / Apple TV), never the
reverse.

**Identity from Deep Interrogate.** iPhone, iPad and Apple TV answer the
standard GATT Device Information Model Number without pairing, with Apple's
model identifier (`iPhone15,2`, `iPad14,1`, `AppleTV11,1`). That names the
family with certainty, so after a Deep Interrogate the row shows `iPhone`,
`iPad` or `Apple TV` as its type and the GAP Device Name as its name (iPad
and Apple TV answer with the generic product name, an iPhone with the name
its owner gave it). An AirPlay Target (message 0x09, which carries the
receiver's IPv4 address) whose Bluetooth Classic inquiry answer declares the
class Set-top Box is named `Apple TV`, and one that declares Desktop or Laptop
`Mac`. The class is the device's own Class of Device, shown as
`CLASSIC CLASS: ...`; a scanner label never feeds it. Any other AirPlay
Target (HomePod, or no Classic answer) stays `Apple AirPlay Target`. Until
one of these, an Apple device stays `Apple Device`. The
identity belongs to the address it was read from; a rotated address starts
again as `Apple Device`.

**Address `00:00:00:00:00:00`** (Windows) is an advertisement sent without an
address (Bluetooth 5 anonymous advertising), shown as an anonymous advertiser
rather than looked up as an IEEE vendor prefix.

### Decoded Apple Watch state

`STATUS: ON WRIST / UNLOCKED` and `STATUS: OFF WRIST / LOCKED` come from the
watch's short Nearby Info message (no TX power, data flag `0x20` set), byte 3
bit `0x80`.

### Decoded iPhone states

| State | How it is decoded |
| :--- | :--- |
| `WI-FI: ON / OFF` | Nearby Info data flag `0x04` |
| `MOBILE DATA: ON / OFF` | Nearby Info data flag `0x02`; OFF only for a phone already seen with it on, while Wi-Fi is on (Wi-Fi-only devices never set it) |
| `APP: <name>` | an app's own Bluetooth service ID is visible, which iOS only allows while the app is on screen |
| `PHONE: UNLOCKED / LOCKED` | Nearby Info status bit `0x08`, calibrated per phone (see below) |

**The overflow area, in plain words.** An iPhone app can keep using Bluetooth
in the background, but iOS then hides the app's real Bluetooth service ID. It
turns the ID into one bit in a shared 128-bit field instead; Apple calls that
field the "overflow area". A set bit means "some app with this hash is running
in the background". Only 128 bits are shared by all apps, so two apps can land
on the same bit, so the scanner never names an app from a bit. When the app
comes to the front, iOS advertises the real ID, which names the app for
certain. Example: Spotify uses ID `3E1D50CD-7E3E-427D-8E1C-B78AA87FE624`.

**How the lock state is learned.** Nearby Info status bit `0x08` flips on
every lock and unlock, but which value means "unlocked" changes each time the
phone rotates its keys (with its address, roughly every 15 minutes). On the
test phone the pairs were `4`/`C`, `F`/`7`, `A`/`2`, `3`/`B` (unlocked/locked
digit) in four key periods. The scanner learns the current meaning without any key:
when an app shows its real ID the phone must be unlocked, and the Handoff +
Nearby Info message sent just before it carries the unlocked value. From then
on, until the 3-byte tag in Nearby Info changes, every packet reads as
`PHONE: LOCKED` or `PHONE: UNLOCKED`. Before that first observation the lock
state is shown as unknown (no badge). Waking the screen without unlocking
flips bit `0x04` instead and does not change the reading.

The foreground-app rule needs the UUIDs of each single packet. GHOST mode
and macOS provide them; the BlueZ (LIVE) path on Linux does not, because
BlueZ keeps every UUID a device has sent in a cached list. On that path the
scanner therefore never reports an app in the foreground and never learns
the lock state.

On Windows (LIVE), Bleak merges each device's latest advertisement with its
latest scan response, and for the same company ID the scan response's
manufacturer data overwrites the advertisement's. An iPhone sends Nearby Info
in the advertisement and the overflow area plus the app UUID in the scan
response, so the merged view loses Nearby Info. The scanner rebuilds the data
of the one packet that just arrived when both carry the same company ID
(`st_winrt.py`), which restores the lock state, Wi-Fi and mobile data on
Windows.

Not visible in Nearby Info on iOS 27: screen on/off, Personal Hotspot,
headphones connecting, which non-Bluetooth app is open.

### Other decoded Apple states

| State | Meaning |
| :--- | :--- |
| `ON WRIST / UNLOCKED` | Apple Watch is being worn and unlocked |
| `OFF WRIST / LOCKED` | Apple Watch taken off the wrist |
| `FINDMY OFFLINE BEACON` | item is broadcasting on the offline Find My network |

An AirTag's "with owner" state is not decoded: the short Find My form only
carries a status byte and key bits, and neither follows the owner's presence.

Because these are decoded states, the live **Events feed** logs the transition
the moment it changes, for example an Apple Watch going `OFF WRIST -> ON WRIST`.

---

## Android / Vantiva set-top boxes (Altibox, Telia, etc.)

- **Class of Device:** e.g. `5898764`
- **OUI example:** `EC:93:7D:**:**:**`
- **What it tells you:** that it's a TV box even when the OS lies.

These STBs often broadcast an empty `ManufacturerData` (`{}`), and their Android
codebase makes the host kernel misidentify them as `icon: phone`. The decoder
forces them back to `Set-Top Box / TV` 📺. The presence of the `110A` / `110C`
A/V profile UUIDs confirms the radio is active and ready.

---

## Sony PlayStation 5 / DualSense

- **Manufacturer ID:** `0x012D` (301)
- **Addressing:** randomised MAC (`AddressType: random`)
- **What it tells you:** wake / pairing activity.

Broadcasts a 26-byte payload starting `02 00 01`, identified as
`Sony PlayStation (PS5 / DualSense)` and shown raw (`PLAYSTATION RAW`). It was
sent while a DualSense was in use with a PS5. Whether the console or the
controller sends it is not yet known (test: turn the controller off and on
twice with marks). The payload stayed byte-identical across an address change,
so it links the rotating addresses of one device.

---

## Google Quick Share and 0xFCF1 (Android)

**Quick Share (service data 0xFEF3).** Android phones, Chromebooks and PCs
that are visible for Quick Share send the Nearby BLE v2 header (published in
google/nearby): a version and slot-count byte, a 10-byte service Bloom
filter, a 4-byte advertisement hash and an optional PSM, then encrypted
endpoint data. The hash does not change when the device rotates its address,
so a second address sending a hash that a live address already sent gets the
tag `SAME NEARBY HASH AS <address>`. The tag states the shared hash; it does
not merge the rows.

**Google 0xFCF1 (service data).** A type byte (`04` in every sample so far)
followed by about 19 rotating bytes, not decoded. A Deep Interrogate of one
such advertiser showed an Android phone; the type does not claim a device
class for the others.

## Meta / Oculus Quest

- **Manufacturer ID:** `0x058E`
- **What it tells you:** a Quest VR headset is present. 🥽

---

## Pet GPS collar (Tractive TG-series)

- **Manufacturer ID:** `0xFFFF`
- **Beacon ID example:** `20130001-xxxx-...`
- **What it tells you:** this is the "where's the cat?" device.

Broadcasts an 8-character alphanumeric tracker ID and a beacon. It exposes a
rich set of GATT services for a deep read: Nordic DFU (`0xFE59`), Nordic UART
(`6E400001`), Battery (`0x180F`) and Device Information (`0x180A`). An active
GATT read extracts the exact firmware revision, hardware revision, model string
and battery percentage.

---

## Standard GATT characteristics (any device)

Beyond vendor payloads, many devices expose standard SIG characteristics that
`decoders/BT_GATT.py` reads directly:

| Characteristic | UUID | Decoded as |
| :--- | :--- | :--- |
| Battery Level | `0x2A19` | percentage 🔋 |
| Model Number | `0x2A24` | text |
| Firmware Revision | `0x2A26` | text |
| Manufacturer Name | `0x2A29` | text |
| Health Thermometer | `0x2A1C` | IEEE-11073 temperature |
| Environment Temp | `0x2A6E` | °C 🌡️ |
| Environment Humidity | `0x2A6F` | % 💧 |
| Heart Rate | `0x2A37` | BPM ❤️ |

---

Want to add an entry? See [`ADDING_DECODERS.md`](ADDING_DECODERS.md).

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
- **OUI example:** `1C:0E:C2:**:**:**`
- **What it tells you:** what the device is currently doing.

Apple phones, watches and AirPods broadcast a "Continuity" payload whose first
byte reveals the active action. A custom device name (for example a phone
renamed to something playful) can be bypassed on Linux via the D-Bus
`Modalias` hardware ID (`v004Cp....`), which exposes the true hardware model.

Payload prefixes:

| Prefix | Meaning |
| :--- | :--- |
| `0215` | iBeacon (carries proximity UUID + major/minor) |
| `09` | AirDrop active |
| `10` | AirPods / nearby audio |
| `12` | Nearby / Continuity (active usage) |
| `16` | Nearby action |
| `0F` | Find My offline-finding network |

The `0F` and `10` prefixes are your friends for "where's my watch / my AirPods".

### Decoded Apple device states

Beyond the message type, the status flags inside the Nearby Info payload reveal
live behaviour. These were found by the toggle-and-diff method (capture, change
one thing, capture again) and are decoded today:

| State | Meaning |
| :--- | :--- |
| `ON WRIST / UNLOCKED` | Apple Watch is being worn and unlocked |
| `OFF WRIST / LOCKED` | Apple Watch taken off the wrist |
| `SCREEN ON / ACTIVE` | device screen is on / in active use |
| `WITH OWNER / SAFE` | AirTag is near its owner (not a tracking alert) |
| `FINDMY OFFLINE BEACON` | item is broadcasting on the offline Find My network |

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

Broadcasts a ~24-byte payload. A long `0x012D` payload (over 20 bytes) indicates
a PS5 rest-mode wake beacon or an actively pairing DualSense controller.

---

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

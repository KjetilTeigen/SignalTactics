# Reading hex changes: how to decode a device's state

This is the core skill behind every state decoder in SignalTactics: make a
device change state on purpose, record what it broadcasts, and prove which
byte means what. No connection, no pairing, no special hardware, and it works
for any kind of device and any kind of state: on/off, worn/removed,
open/closed, playing/paused, charging, anything you can switch yourself.

The second half is a real worked example: an LG OLED TV switched on and off.

---

## The quick way: the recorder

The recorder keeps **every** packet of one device while you change it, and you
label each change. When you stop, it analyzes every byte for you. It exists in
the web UI and on the command line; both save the same file and print the same
analysis.

**Web UI:** lock the device in the list, press **RECORD STATES**, then each
time you change the device press **ON** / **OFF**, or type your own label
(`worn`, `open`, `playing`...) and press **MARK**. Press **STOP AND ANALYZE**.

**CLI:**

```bash
python3 record_device.py <DEVICE_ID> --labels on,off
```

Change the device, then type `1` (first label), `2` (second label) or any word,
and press Enter. Type `s` to stop. `--labels worn,removed` sets your own
shortcuts, `--seconds 120` stops by itself, and

```bash
python3 record_device.py --analyze data/recordings/recording_<device>_<time>.jsonl
```

analyzes a saved recording again, including one somebody attached to an issue.

**Rule of thumb:** do every change at least twice (on, off, on, off). One
change cannot tell a state from a counter; two can.

### What the analysis tells you

For every manufacturer field and service-data field, byte by byte:

| Verdict | Meaning | What to do |
| :--- | :--- | :--- |
| `STATE` | The byte has one value per label, the same every time | Decode it directly |
| `EVENT COUNTER` | Changes only when you change the device, and keeps climbing. If it says *parity follows your labels*, odd and even map to your states | Decode the parity, or log each change as an event |
| `bit N follows your labels` | One bit of a busy byte is a flag (typical for wearables) | Decode that bit |
| `ROLLING COUNTER` | Climbs on its own, also between your changes | Ignore |
| `NOISE` | Changes on its own without a pattern | Ignore |
| `CHANGES ... not consistent yet` | It moved with your changes, but not the same way every time | Record again, longer or with more cycles |

It also lists service UUIDs and fields that only appear under some labels (a
TV that adds audio/video services when on, a wake-up packet), and drafts the
decoder for the community section of `decoders/passive.py`, ready to paste.
Check the draft against a second recording before you open a pull request.

The file in `data/recordings/` only holds the one device you recorded, so it is
safe to attach to a "New device capture" issue.

`hex_diff_analyzer.py <DEVICE_ID>` is still there as a live byte-by-byte viewer
when you just want to watch.

---

## The method by hand (what the recorder does for you)

1. **Baseline.** Leave the device alone for 10 to 20 seconds. Whatever changes
   now is not state (rolling counters, salts, random IDs): ignore those bytes.
2. **One change at a time,** and note the time of each.
3. **Correlate.** Candidates are the bytes that moved at your change and not
   during the baseline.
4. **State or counter? Repeat the change.** This decides everything:

   | When you repeat ON, OFF, ON, OFF the byte... | It is |
   | :--- | :--- |
   | goes back to the same value each time (`01`, `00`, `01`, `00`) | a **state** |
   | keeps climbing (`05`, `06`, `07`, `08`) | an **event counter**: it says *that* something changed; its parity may carry the state |
   | changes on every packet, change or not | a rolling counter or noise |

5. **Interleaved packets.** Many devices take turns between two or three
   advertisements (one with a manufacturer payload, one with service UUIDs, a
   scan response with the name). A field that comes and goes between packets
   is not a state change.
6. **Observations and hypotheses separately.** "Byte 0 went 04 to 05 when I
   pressed power" is an observation. "Byte 0 is the power state" is a
   hypothesis until step 4 confirms it.
7. **Decode only confirmed values,** as one `POWER:`, `STATUS:` or `MGMT:` tag
   (see [ADDING_DECODERS.md](ADDING_DECODERS.md#reporting-a-state-the-important-part)),
   so the state never flaps on an unknown value.
8. **Share safely:** your own device only, last three octets of any address
   redacted (`XX:XX:XX:**:**:**`).

---

## Worked example: LG OLED TV (OLED77C35LA, 2023)

Captured on a MacBook with `hex_diff_analyzer.py`. The TV started in deep
standby, was switched **on**, then **off** again about 11 seconds later.
Abridged output (the macOS UUID is replaced with `<UUID>`, and the embedded
address is redacted):

```text
$ python3 hex_diff_analyzer.py <UUID>

[16:28:13.171] RSSI: -89 dBm | Name: [LG] webOS TV OLED77C35LA
MFG [0x00C4] INITIAL : 04 F4 14 12 16 FD 81
UUIDs (1): 0000FEB9

[16:28:23.301] RSSI: -97 dBm | Name: [LG] webOS TV OLED77C35LA
SVC [0000FC52] INITIAL : 70 38 00 00 01 20 28 BC ** ** ** 08 00 22 01 15
UUIDs (0): None

[16:28:23.611] RSSI: -84 dBm | Name: [LG] webOS TV OLED77C35LA    <- power ON pressed
MFG [0x00C4] CHANGED : [04->05] F4 14 12 16 FD 81
Byte 0: 0x04 -> 0x05
UUIDs (1): 0000FEB9

[16:28:24.805] ... UUIDs (0): None          <- the two packets keep
[16:28:25.105] ... UUIDs (1): 0000FEB9         taking turns: not a change
  (unchanged lines removed)

[16:28:34.984] RSSI: -89 dBm | Name: [LG] webOS TV OLED77C35LA    <- power OFF pressed
MFG [0x00C4] CHANGED : [05->06] F4 14 12 16 FD 81
Byte 0: 0x05 -> 0x06
UUIDs (1): 0000FEB9
```

### Reading it

| Step | What the capture shows |
| :--- | :--- |
| Identify | Manufacturer ID `0x00C4` is LG Electronics. Service UUID `0xFEB9` is LG's registered member UUID. |
| Baseline | For 10 seconds in deep standby nothing changed: `04 F4 14 12 16 FD 81`. So there is no rolling counter ticking on its own. |
| Action: ON | At 16:28:23.6 only **byte 0** changed, `04` to `05`. Bytes 1 to 6 did not move. |
| Action: OFF | At 16:28:34.9 only **byte 0** changed again, `05` to `06`. |
| Interleaving | The lines alternating between `UUIDs (1): 0000FEB9` and `UUIDs (0)` are two advertisements taking turns, not state. |
| Extra packet | One `0xFC52` service-data packet appeared 0.3 s **before** power on. It contains `20 28 BC ** ** **`: a registered address prefix (`20:28:BC`, Visionscape Co., Ltd., most likely the TV's radio module maker). `0xFC52` is not in the public UUID tables we checked; it is probably a newer LG member UUID. |

### What we can say, and what we cannot yet

**Observed:**

- Byte 0 changes exactly when the power state changes, and only then. It went
  up by one at power on and by one again at power off.
- Bytes 2 to 4 stayed `14 12 16` the whole time, on and off.
- The TV sends a one-off `FC52` packet carrying an address at wake.

**Hypotheses (not confirmed):**

1. Byte 0 is a **power-event counter**, not a power state: `04` to `05` to `06`
   is step 5's "keeps climbing" row.
2. Its **parity** might carry the state: deep standby `04` (even), on `05`
   (odd), off `06` (even). One cycle cannot prove this.
3. On this 2023 model bytes 2 to 4 are not the power state, or the ON
   signature (`15 13 17`, seen on other LG TVs) only appears after a longer
   time on than 11 seconds.

### The next experiment (two minutes)

Use the recorder: `python3 record_device.py <UUID> --labels on,off` (or
RECORD STATES in the UI), and press the labels as you go.

1. Switch the TV **on** and leave it on for at least 60 seconds. Does byte 0
   go to `07` (odd)? Do bytes 2 to 4 change to `15 13 17` after a while? Do
   more service UUIDs appear?
2. Switch it **off**, and leave it alone for a few minutes. Does byte 0 move
   again without a button press (for example when the TV drops from soft
   standby into deep standby)?
3. Do two more quick on/off cycles. Does the counter keep climbing (`08`,
   `09`, `0A`)? Is it always odd when on?

If byte 0 is odd every time the TV is on and even every time it is off, the
decoder becomes "power state from the parity of byte 0". If not, byte 0 still
tells the scanner exactly **when** the TV was switched, which is worth a
timestamped event of its own.

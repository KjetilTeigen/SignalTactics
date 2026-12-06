# Reading hex changes: how to decode a device's state

This is the core skill behind every state decoder in SignalTactics. You make a
device change state on purpose, watch which bytes of its advertisement change,
and prove which byte means what. No connection, no pairing, no special
hardware: just `hex_diff_analyzer.py` and a device you own.

The second half is a real worked example: an LG OLED TV switched on and off.

---

## The method

### 1. Find your device

Run the scanner (or `python3 raw_ble.py`) and note your device's ID: a MAC
address on Linux and Windows, a CoreBluetooth UUID on macOS (macOS hides real
BLE addresses and gives every device a per-computer UUID instead).

### 2. Start the diff and record a baseline

```bash
python3 hex_diff_analyzer.py <DEVICE_ID>
```

Leave the device alone for at least 10 to 20 seconds first. Every line prints
the payload; when bytes change, the tool marks them (`[04->05]`) and lists them
(`Byte 0: 0x04 -> 0x05`).

What changes **while you do nothing** is not state: rolling counters,
encryption salts, random identifiers. Write those byte positions down and
ignore them from now on.

### 3. Change one thing, and note the time

Press one button: power on, put the watch on, open the lid. Note the clock time
(the tool timestamps every line, so you can match your action to the output).
Change only one thing at a time.

### 4. Find the bytes that moved at your action

The candidates are the bytes that changed at the moment you acted and not
during the baseline.

### 5. State or counter? Repeat the change

This is the step people skip, and it decides everything:

| What you see when you repeat ON, OFF, ON, OFF | What the byte is |
| :--- | :--- |
| The byte goes back to the same value each time (`01`, `00`, `01`, `00`) | A **state**: decode the values directly |
| The byte keeps climbing (`05`, `06`, `07`, `08`) | A **counter of events**: it tells you *that* something changed, not *what* |
| The byte changes on every packet, action or not | Noise or a rolling counter: ignore it |

A counter can still carry state, for example if odd always means on and even
always means off. Only repeated cycles can show that.

### 6. Watch for interleaved packets

Many devices take turns between two or three different advertisements (one
with a manufacturer payload, one with service UUIDs, a scan response with the
name). The tool keeps one baseline per manufacturer ID and one per service-data
UUID, so a real byte change is always marked with `CHANGED`. It also prints a
line whenever the list of advertised UUIDs differs from the previous packet,
so packets that take turns show up as lines that flip back and forth
(`UUIDs (1)`, `UUIDs (0)`, `UUIDs (1)`...). Those are not state changes.

### 7. Write down observations and hypotheses separately

"Byte 0 went 04 to 05 when I pressed power" is an observation. "Byte 0 is the
power state" is a hypothesis until step 5 confirms it.

### 8. Turn it into a decoder (only confirmed values)

Report the state as one `POWER:`, `STATUS:` or `MGMT:` tag (see
[ADDING_DECODERS.md](ADDING_DECODERS.md#reporting-a-state-the-important-part)).
Emit a state only for byte values you have confirmed; say nothing for unknown
values, so the state never flaps.

### 9. Share it safely

Open a "New device capture" issue or a pull request with the lines from your
own device only. Redact the last three octets of any address
(`XX:XX:XX:**:**:**`).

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

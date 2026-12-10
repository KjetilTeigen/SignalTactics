"""
SignalTactics - phone states that need memory between packets.

Two Apple Nearby Info states cannot be read from one packet alone:

  MOBILE DATA: OFF   only meaningful for a phone already seen with it on
  PHONE: LOCKED /    Nearby Info status bit 0x08, whose meaning is learned
  PHONE: UNLOCKED    per phone and per key period

Both functions take the decoded tags of one packet and add the state tag in
place. Pure Python, standard library only, so the scanner and the offline
checker (lock_check.py) run exactly the same logic.
"""
import re
import time

MAX_SEEN = 20000

# Apple Nearby Info only sets the mobile-data flag while Wi-Fi is on, and
# Wi-Fi-only devices never set it. So "MOBILE DATA: OFF" is only shown for an
# address that has been seen with mobile data on, while its Wi-Fi is on.
CELL_SEEN = set()


def apply_mobile_data(addr, tags):
    """Add MOBILE DATA: OFF in place when it can be told apart from 'no modem'."""
    if "MOBILE DATA: ON" in tags:
        if len(CELL_SEEN) > MAX_SEEN:
            CELL_SEEN.clear()
        CELL_SEEN.add(addr)
    elif (addr in CELL_SEEN and "WI-FI: ON" in tags and "MOBILE DATA: OFF" not in tags
          and not any(t.startswith("HANDOFF:") for t in tags)):
        # A Handoff message next to Nearby Info leaves no room for the extra
        # byte, so iOS clears the flag there: say nothing rather than OFF.
        tags.append("MOBILE DATA: OFF")
    return tags


# Lock state, learned per phone. Nearby Info status bit 0x08 flips on every
# lock and unlock, but which value means "unlocked" changes each time the
# phone rotates its keys (seen on a test iPhone over 4 key periods). An app
# that shows its own service UUID is in the foreground, so the phone is
# unlocked; the Handoff + Nearby Info burst sent just before it carries the
# unlocked value. That calibrates the bit until the 3-byte tag changes.
LOCK_CAL = {}      # addr -> (tag, unlocked value of bit 0x08)
LAST_NI = {}       # addr -> (time, tag, status, sent with Handoff)
LOCK_CAL_WINDOW_S = 3.0
LOCK_BIT = 0x08
_NI_RAW = re.compile(r"NEARBY INFO RAW: STATUS ([0-9A-F]{2}) FLAGS [0-9A-F]{2} TAG ([0-9A-F]{6})")


def nearby_info(tags):
    """(status byte, 3-byte tag hex) from a packet's tags, or None."""
    m = next((r for r in map(_NI_RAW.match, tags) if r), None)
    return (int(m.group(1), 16), m.group(2)) if m else None


def apply_lock_state(addr, tags, now=None):
    """Add PHONE: LOCKED / PHONE: UNLOCKED in place when it is known."""
    now = time.time() if now is None else now
    if len(LAST_NI) > MAX_SEEN:
        LAST_NI.clear(); LOCK_CAL.clear()
    ni = nearby_info(tags)
    if ni:
        status, tag = ni
        LAST_NI[addr] = (now, tag, status, any(t.startswith("HANDOFF:") for t in tags))
        cal = LOCK_CAL.get(addr)
        if cal and cal[0] == tag:
            tags.append("PHONE: UNLOCKED" if (status & LOCK_BIT) == cal[1] else "PHONE: LOCKED")
    if any(t.startswith("APP IN FOREGROUND:") for t in tags):
        last = LAST_NI.get(addr)
        if last and last[3] and 0 <= now - last[0] <= LOCK_CAL_WINDOW_S:
            LOCK_CAL[addr] = (last[1], last[2] & LOCK_BIT)
        # An app on screen outranks an older calibration: never both labels.
        while "PHONE: LOCKED" in tags:
            tags.remove("PHONE: LOCKED")
        if "PHONE: UNLOCKED" not in tags:
            tags.append("PHONE: UNLOCKED")
    return tags


def reset():
    """Forget everything learned (new capture, seek, replay end)."""
    CELL_SEEN.clear(); LOCK_CAL.clear(); LAST_NI.clear()

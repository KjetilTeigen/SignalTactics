"""
SignalTactics - phone states that need memory between packets.

Two Apple Nearby Info states cannot be read from one packet alone:

  MOBILE DATA: OFF   only meaningful for a phone already seen with it on
  PHONE: LOCKED /    Nearby Info status bit 0x08, whose meaning is learned
  PHONE: UNLOCKED    per phone and per key period

Both functions take the decoded tags of one packet and add the state tag in
place. Pure Python, standard library only.

Contributed by: @KjetilTeigen (TeigenRF)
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


def update_shown_states(dev, tags):
    """Keep the last lock / mobile-data reading for display (dev["_shown"]).

    Both readings come only from Nearby Info packets, and iOS interleaves those
    with other packets (on Windows they can be minutes apart), so a reading is
    kept until a packet that can say otherwise arrives:
      - an app in the foreground means PHONE: UNLOCKED;
      - a Nearby Info packet sets PHONE to its reading, or clears it when the
        lock cannot be read (no calibration for this key period);
      - a Nearby Info packet sets MOBILE DATA to its reading, or clears it,
        except next to Handoff, where iOS leaves the flag out.
    """
    shown = dev.setdefault("_shown", {})
    if any(t.startswith("APP IN FOREGROUND:") for t in tags):
        shown["PHONE"] = "PHONE: UNLOCKED"
    if not nearby_info(tags):
        return shown
    shown["PHONE"] = next((t for t in tags if t.startswith("PHONE: ")), "")
    cell = next((t for t in tags if t.startswith("MOBILE DATA: ")), "")
    if cell or not any(t.startswith("HANDOFF:") for t in tags):
        shown["MOBILE DATA"] = cell
    return shown


# Foreground app UUID changes. An iOS app on screen advertises its own 128-bit
# service UUID, so a change in the set of those UUIDs is an app switch. iOS
# interleaves packets that carry the UUID with Nearby Info packets that do not,
# so a UUID counts as present until it has been absent for APP_UUID_HOLD_S;
# without that hold the set would flap on every packet.
APP_UUID_HOLD_S = 6.0


def track_app_uuids(dev, uuids, now, app_names):
    """Update one device's foreground app UUID state from one Apple packet.

    dev is the device's state dict; uuids are this packet's service UUIDs;
    app_names maps upper-case UUIDs to app names. Returns the text of an event
    worth logging ("app on screen -> X" / "app left screen") or None.
    """
    last = dev.setdefault("_uuid_last", {})
    for u in uuids or []:
        if len(u) == 36:
            last[u.upper()] = now
    for u in [k for k, t in last.items() if now - t > APP_UUID_HOLD_S]:
        del last[u]
    active = frozenset(last)
    prev = dev.get("_fg_uuids")
    dev["_fg_uuids"] = active
    if prev is None or active == prev:
        return None
    dev["_app_switches"] = dev.get("_app_switches", 0) + 1
    added = sorted(active - prev)
    if added:
        dev["_app_switch_at"] = now
        return "app on screen -> " + app_names.get(added[0], f"UNKNOWN APP ({added[0][:8]})")
    if not active:
        dev["_app_switch_at"] = now
        return "app left screen"
    return None


# A name that an iOS app advertises. An app advertising its own service UUID
# can put a local name in the same packet; Spotify sends "4" on iPhone and iPad
# alike (198 of 198 Spotify packets in a recording, no other packet). That is
# the app's name, so it must never become the device's name. A phone's own
# name (as Windows or macOS report it) also rides on app packets, but it shows
# up on packets without an app UUID too, so it is never taken for an app's.
def note_app_name(dev, is_apple, uuids, local_name):
    """Count where local_name was seen: with an app's 128-bit UUID or without."""
    if not local_name:
        return
    with_app = is_apple and any(len(u) == 36 for u in uuids or [])
    names = dev.setdefault("_app_names" if with_app else "_plain_names", [])
    if local_name not in names:
        names.append(local_name)


def is_app_name(dev, name):
    """Seen only together with an app UUID, never on its own."""
    return bool(name) and name in dev.get("_app_names", []) and name not in dev.get("_plain_names", [])


# Quick Share (0xFEF3) advertisement hash: it stays the same when an Android
# phone rotates its address, so a second address with the same hash is
# linked to the first one. The tag states the shared hash, nothing more.
NEARBY_HASH_OWNER = {}
NEARBY_HASH_HOLD_S = 900


def link_nearby_hash(addr, tags, now, last_seen):
    """'SAME NEARBY HASH AS <addr>' when another live address sent this hash.

    last_seen(addr) gives that address's last-seen time, or None if gone.
    """
    h = next((t[len("NEARBY ADV HASH: "):] for t in tags if t.startswith("NEARBY ADV HASH: ")), None)
    if not h:
        return None
    owner = NEARBY_HASH_OWNER.get(h)
    seen = last_seen(owner) if owner and owner != addr else None
    if seen is not None and now - seen <= NEARBY_HASH_HOLD_S:
        return f"SAME NEARBY HASH AS {owner}"
    NEARBY_HASH_OWNER[h] = addr
    return None


# AirPlay Target address hand-over. A Mac (seen three times on a MacBook Pro)
# takes a new random address, and a new type 0x16 body, each time it sleeps
# and wakes, but keeps advertising the same AirPlay IPv4 address and port.
# A new address is the same receiver when it sends that address:port and the
# previous sender went quiet before the new one appeared. If both send it at
# the same time they are two receivers (same private IP on two networks) and
# nothing is linked.
AIRPLAY_OWNER = {}
AIRPLAY_SHARED = set()     # address:port sent by two live receivers: never linked
AIRPLAY_HANDOVER_S = 1800
AIRPLAY_OVERLAP_S = 3.0


def link_airplay_successor(addr, tags, now, first_seen, last_seen):
    """The previous address of this AirPlay receiver, or None.

    first_seen(a) / last_seen(a) give an address's first and last packet time,
    or None when it is unknown.
    """
    key = next((t[len("AIRPLAY TARGET: "):] for t in tags if t.startswith("AIRPLAY TARGET: ")), None)
    if not key or ":" not in key or key in AIRPLAY_SHARED:   # the port is part of the key
        return None
    owner = AIRPLAY_OWNER.get(key)
    if owner == addr:
        return None
    if owner is None:
        AIRPLAY_OWNER[key] = addr
        return None
    old_last, new_first = last_seen(owner), first_seen(addr)
    if old_last is None or new_first is None or now - old_last > AIRPLAY_HANDOVER_S:
        AIRPLAY_OWNER[key] = addr          # the old one is gone for good
        return None
    if old_last > new_first + AIRPLAY_OVERLAP_S:
        return None                        # both alive: two receivers
    AIRPLAY_OWNER[key] = addr
    return owner


def airplay_key(tags):
    return next((t[len("AIRPLAY TARGET: "):] for t in tags if t.startswith("AIRPLAY TARGET: ")), None)


def airplay_shared(key):
    """Both addresses kept sending: two receivers. Stop linking this key."""
    if key:
        AIRPLAY_SHARED.add(key)
        AIRPLAY_OWNER.pop(key, None)


def reset():
    """Forget everything learned (new capture, seek, replay end)."""
    CELL_SEEN.clear(); LOCK_CAL.clear(); LAST_NI.clear(); NEARBY_HASH_OWNER.clear(); AIRPLAY_OWNER.clear(); AIRPLAY_SHARED.clear()

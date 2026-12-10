#!/usr/bin/env python3
"""
SignalTactics - check the learned iPhone lock state against a marked recording.

Replays a state recording (data/recordings/*.jsonl, made with the Record
button or record_device.py) through the same decoders and the same lock logic
the scanner uses (st_phone_state.apply_lock_state), then compares every
PHONE: LOCKED / PHONE: UNLOCKED reading with the marks.

Marks are free text. A label containing "unlock" means unlocked, any other
label containing "lock" means locked, and a label naming an app on screen
("open ...", "app", or a known app such as "spotify") means unlocked, since an
app in the foreground needs an unlocked phone. --unlocked / --locked set
labels explicitly. Any other label is listed and not graded, and it also ends
the previous mark's grading. A mark is made some seconds after the action
(default 2 to 9 s), so a reading counts for a mark from LAG_MIN seconds before
it, and readings in the window where the next action may already have happened
are not graded.

For each key period (3-byte Nearby Info tag) the report also works out, from
the marks alone, which value of status bit 0x08 meant unlocked, and compares
that with what the scanner learned. A recording only "holds" with no
mismatches and at least two toggles each way (a mark that only states the
starting state, with no change in the data near it, is not a toggle).

    python3 lock_check.py data/recordings/recording_iPhone_20261210-101500.jsonl
    python3 lock_check.py --lag-min 2 --lag-max 9 --timeline FILE [FILE ...]

Exit code 0 = holds, 1 = mismatches, 2 = not enough data. Standard library only.
"""
import argparse
import os
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import st_phone_state as phone          # noqa: E402
from st_recorder import Recording       # noqa: E402
import decoders.registry as registry    # noqa: E402
import decoders.passive                 # noqa: E402,F401  (registers the decoders)
from decoders.apple_continuity import APP_UUIDS   # noqa: E402

UNLOCKED, LOCKED = "UNLOCKED", "LOCKED"


APP_WORDS = ("open", "app") + tuple(name.lower() for name in APP_UUIDS.values())


def mark_state(label, unlocked=(), locked=()):
    """(state or None, why) for one free-text mark label."""
    low = label.strip().lower()
    if low in unlocked:
        return UNLOCKED, "--unlocked"
    if low in locked:
        return LOCKED, "--locked"
    if "unlock" in low:
        return UNLOCKED, "says unlocked"
    if "lock" in low:
        return LOCKED, "says locked"
    if any(w in low.split() or (len(w) > 3 and w in low) for w in APP_WORDS):
        return UNLOCKED, "app on screen"
    return None, "not graded"


def decode_packet(addr, packet, uuids_cached=False):
    """Tags for one recorded packet, as the scanner would make them."""
    mfg = " | ".join(f"{cid}:{hexs}" for cid, hexs in (packet.get("mfg") or {}).items())
    svc = " | ".join(f"{uuid}:{hexs}" for uuid, hexs in (packet.get("svc") or {}).items())
    ctx = {"addr": addr, "name": packet.get("name", ""), "vendor": "", "mfg_hex": mfg,
           "svc_data_hex": svc, "uuid_names": "", "service_uuids": list(packet.get("uuids") or []),
           "uuids_cached": uuids_cached, "service_count": len(packet.get("uuids") or []),
           "ble_class": "", "icon": "", "detected_type": "", "intel": []}
    registry.run_passive(ctx)
    seen = set()
    tags = [t for t in ctx["intel"] if not (t in seen or seen.add(t))]
    return phone.apply_lock_state(addr, phone.apply_mobile_data(addr, tags), packet["t"])


def check(path, lag_min=2.0, lag_max=9.0, timeline=False, out=print, unlocked=(), locked=()):
    rec = Recording.load(path)
    phone.reset()
    addr = rec.device or "device"
    t0 = rec.started
    rel = lambda t: t - t0                                       # noqa: E731

    unlocked = {u.strip().lower() for u in unlocked}
    locked = {u.strip().lower() for u in locked}
    marks = []
    for m in sorted(rec.marks, key=lambda m: m["t"]):
        state, why = mark_state(m["label"], unlocked, locked)
        marks.append({"t": m["t"], "label": m["label"], "state": state, "why": why})

    def expected_at(t):
        """(state, mark index) a reading at t must show, 'transition', or None."""
        for i in range(len(marks) - 1, -1, -1):
            m = marks[i]
            if t >= m["t"] - lag_min:
                nxt = marks[i + 1] if i + 1 < len(marks) else None
                if nxt and t >= nxt["t"] - lag_max:
                    return "transition", None
                return (m["state"], i) if m["state"] else (None, None)
        if marks and t >= marks[0]["t"] - lag_max:
            return "transition", None
        return None, None

    periods = {}          # tag -> stats
    mismatches, rows = [], []
    per_mark = defaultdict(Counter)
    graded = Counter()
    last_read, last_bit = None, None
    bit_flips = []        # (t, tag, old bit, new bit)

    for p in sorted(rec.packets, key=lambda p: p["t"]):
        before = phone.LOCK_CAL.get(addr)
        tags = decode_packet(addr, p)
        after = phone.LOCK_CAL.get(addr)
        ni = phone.nearby_info(tags)
        fg = next((t for t in tags if t.startswith("APP IN FOREGROUND:")), "")
        read = next((t.split(": ", 1)[1] for t in tags if t.startswith("PHONE: ")), None)
        exp, idx = expected_at(p["t"])

        if ni:
            status, tag = ni
            st = periods.setdefault(tag, {"first": p["t"], "last": p["t"], "ni": 0, "learned": [],
                                          "truth": Counter(), "ok": 0, "bad": 0, "unknown": 0})
            st["last"] = p["t"]
            st["ni"] += 1
            bit = status & phone.LOCK_BIT
            if last_bit is not None and bit != last_bit[1] and tag == last_bit[0]:
                bit_flips.append((p["t"], tag, last_bit[1], bit))
            last_bit = (tag, bit)
            if exp in (UNLOCKED, LOCKED):
                st["truth"][(bit, exp)] += 1
        if after != before and after:
            periods.setdefault(after[0], {"first": p["t"], "last": p["t"], "ni": 0, "learned": [],
                                          "truth": Counter(), "ok": 0, "bad": 0, "unknown": 0})
            periods[after[0]]["learned"].append((p["t"], after[1]))
            rows.append((p["t"], f"learned: tag {after[0]}, bit 0x08 = {after[1]:#04x} means unlocked ({fg})"))

        if exp in (UNLOCKED, LOCKED) and (ni or fg):
            key = ni[1] if ni else None
            if read is None:
                graded["unknown"] += 1
                per_mark[idx]["unknown"] += 1
                if key:
                    periods[key]["unknown"] += 1
            elif read == exp:
                graded["ok"] += 1
                per_mark[idx]["ok"] += 1
                if key:
                    periods[key]["ok"] += 1
            else:
                graded["bad"] += 1
                per_mark[idx]["bad"] += 1
                if key:
                    periods[key]["bad"] += 1
                why = fg if fg else (f"status {ni[0]:02X}, tag {ni[1]}" if ni else "")
                mismatches.append((p["t"], exp, read, why, marks[idx]))
        if read and read != last_read:
            rows.append((p["t"], f"reads PHONE: {read}" + (f" ({fg})" if fg else "")))
            last_read = read

    # ----- report -----
    out(f"Recording: {os.path.basename(path)}")
    out(f"Device {addr} {rec.name}, {len(rec.packets)} packets, {len(marks)} marks, "
        f"mark lag {lag_min:g} to {lag_max:g} s")
    # Toggles: a mark whose state differs from the previous graded mark, or a
    # first mark with a bit 0x08 flip near it. A first mark without one only
    # states how the recording started.
    toggles, prev = Counter(), None
    for m in marks:
        m["flip"] = [f for f in bit_flips if m["t"] - lag_max - 3 <= f[0] <= m["t"] + 1]
        if not m["state"]:
            continue
        m["toggle"] = (m["state"] != prev) if prev else bool(m["flip"])
        if m["toggle"]:
            toggles[m["state"]] += 1
        prev = m["state"]
    out(f"Toggles: {toggles[UNLOCKED]} to unlocked, {toggles[LOCKED]} to locked")

    out("")
    out("Marks")
    for i, m in enumerate(marks):
        if not m["state"]:
            out(f"  {rel(m['t']):7.1f} s  '{m['label']}' -> not graded")
            continue
        c = per_mark.get(i, Counter())
        lag = (f", bit 0x08 flipped {m['t'] - m['flip'][-1][0]:.1f} s before the mark" if m["flip"]
               else ", no bit 0x08 flip near it")
        kind = "toggle" if m.get("toggle") else "no change"
        out(f"  {rel(m['t']):7.1f} s  '{m['label']}' -> {m['state']} ({m['why']}, {kind})")
        out(f"             ok {c['ok']}, wrong {c['bad']}, no reading {c['unknown']}{lag}")

    out("")
    out("Key periods (Nearby Info tag)")
    for tag, st in sorted(periods.items(), key=lambda kv: kv[1]["first"]):
        truth = st["truth"]
        unl = {b for (b, s), n in truth.items() if s == UNLOCKED}
        lck = {b for (b, s), n in truth.items() if s == LOCKED}
        if len(unl) == 1 and len(lck) == 1 and unl != lck:
            from_marks = f"marks say bit 0x08 = {next(iter(unl)):#04x} means unlocked"
            truth_bit = next(iter(unl))
        elif truth:
            from_marks = "marks give no clean split: " + ", ".join(
                f"{b:#04x}/{s.lower()} x{n}" for (b, s), n in sorted(truth.items()))
            truth_bit = None
        else:
            from_marks = "no graded packets"
            truth_bit = None
        learned = ", ".join(f"{b:#04x} at {rel(t):.1f} s" for t, b in st["learned"]) or "never learned"
        agree = ""
        if truth_bit is not None and st["learned"]:
            agree = "  AGREES" if all(b == truth_bit for _, b in st["learned"]) else "  DISAGREES"
        out(f"  {tag}  {rel(st['first']):7.1f} to {rel(st['last']):7.1f} s, {st['ni']} Nearby Info")
        out(f"          learned: {learned}; {from_marks}{agree}")
        out(f"          readings ok {st['ok']}, wrong {st['bad']}, no reading {st['unknown']}")

    if mismatches:
        out("")
        out(f"Mismatches ({len(mismatches)})")
        for t, exp, read, why, m in mismatches[:30]:
            out(f"  {rel(t):7.1f} s  expected {exp}, read {read}  [{why}]  "
                f"(mark '{m['label']}' at {rel(m['t']):.1f} s)")
        if len(mismatches) > 30:
            out(f"  ... {len(mismatches) - 30} more, up to {rel(mismatches[-1][0]):.1f} s")

    if timeline:
        out("")
        out("Timeline")
        for t, text in rows:
            out(f"  {rel(t):7.1f} s  {text}")

    out("")
    out(f"Graded readings: ok {graded['ok']}, wrong {graded['bad']}, no reading {graded['unknown']}")
    warnings = []
    few = toggles[UNLOCKED] < 2 or toggles[LOCKED] < 2
    if few:
        warnings.append("each direction needs at least 2 toggles")
    if graded["ok"] + graded["bad"] == 0:
        warnings.append("no graded readings (no calibration, or marks too close together)")
    unlearned = [t for t, st in periods.items() if not st["learned"] and st["truth"]]
    if unlearned:
        warnings.append(f"{len(unlearned)} key period(s) with marks were never learned: "
                        "no foreground app UUID in them")
    for w in warnings:
        out(f"Warning: {w}")
    if graded["bad"]:
        out("Verdict: DOES NOT HOLD")
        return 1
    if graded["ok"] == 0:
        out("Verdict: NOT ENOUGH DATA")
        return 2
    if few:
        out("Verdict: CONSISTENT, but too few toggles to confirm")
        return 2
    out("Verdict: HOLDS for this recording")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[1],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="+", help="recording JSONL file(s)")
    ap.add_argument("--lag-min", type=float, default=2.0, help="shortest mark lag after the action (s)")
    ap.add_argument("--lag-max", type=float, default=9.0, help="longest mark lag after the action (s)")
    ap.add_argument("--timeline", action="store_true", help="also list every learned value and reading change")
    ap.add_argument("--unlocked", default="", help="comma-separated mark labels that mean unlocked")
    ap.add_argument("--locked", default="", help="comma-separated mark labels that mean locked")
    a = ap.parse_args(argv)
    worst = 0
    for i, f in enumerate(a.files):
        if i:
            print("\n" + "=" * 60 + "\n")
        worst = max(worst, check(f, a.lag_min, a.lag_max, a.timeline,
                                 unlocked=[x for x in a.unlocked.split(",") if x.strip()],
                                 locked=[x for x in a.locked.split(",") if x.strip()]))
    return worst


if __name__ == "__main__":
    sys.exit(main())

"""
Tests for the learned iPhone lock state (st_phone_state) and lock_check.py.

Every packet here is synthetic: made-up tags and payloads, no capture data.

    python3 -m unittest discover -s tests
"""
import io
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import st_phone_state as phone           # noqa: E402
import lock_check                        # noqa: E402
from st_recorder import Recording        # noqa: E402

SPOTIFY = "3E1D50CD-7E3E-427D-8E1C-B78AA87FE624"
ADDR = "TEST-PHONE"


def ni(status, tag, handoff=False):
    """Apple payload: Nearby Info (status, flags 0x1C, 3-byte tag), plus Handoff."""
    body = f"1005{status:02X}1C{tag}"
    if handoff:
        body += "0C0E00B900" + "00" * 11
    return {"004C": body}


def overflow():
    return {"004C": "01" + "00" * 15 + "40"}


def build(path, polarity_marks_swapped=False, uuids_cached=False):
    """A 190 s recording over two key periods with opposite polarity: two
    unlocks and two locks in the first, one of each in the second."""
    rec = Recording(ADDR, name="Test iPhone", tool="test")
    rec.started = 1000.0
    t = rec.started
    # (action time, unlocked?) ; key rotation at 130 s flips the polarity
    actions = [(20, True), (50, False), (80, True), (110, False), (140, True), (170, False)]
    lags = [5, 5, 4, 6, 5, 5]

    def status(sec, unlocked):
        tag_a = sec < 130
        unl_bit = 0x00 if tag_a else 0x08
        bit = unl_bit if unlocked else unl_bit ^ 0x08
        return 0x14 | bit, ("AABBCC" if tag_a else "DDEEFF")

    state = False
    for sec in range(0, 190):
        for a, u in actions:
            if a == sec:
                state = u
        st, tag = status(sec, state)
        just_unlocked = any(a == sec and u for a, u in actions)
        rec.add_packet(mfg=ni(st, tag, handoff=just_unlocked), t=t + sec)
        if state:
            rec.add_packet(mfg=overflow(), uuids=[SPOTIFY], t=t + sec + 0.5)
    for (a, u), lag in zip(actions, lags):
        label = "unlocked" if u != polarity_marks_swapped else "locked"
        rec.mark(label, t=t + a + lag)
    return rec.save(os.path.dirname(path))


class LockStateTests(unittest.TestCase):
    def setUp(self):
        phone.reset()

    def test_learns_and_reads(self):
        tags = phone.apply_lock_state(ADDR, ["NEARBY INFO RAW: STATUS 14 FLAGS 1C TAG AABBCC", "HANDOFF: SEQ 0x00B9, CLIPBOARD COPY NO"], 10.0)
        self.assertNotIn("PHONE: LOCKED", tags)
        phone.apply_lock_state(ADDR, ["APP IN FOREGROUND: SPOTIFY (PHONE UNLOCKED)"], 10.5)
        self.assertIn("PHONE: LOCKED", phone.apply_lock_state(ADDR, ["NEARBY INFO RAW: STATUS 1C FLAGS 1C TAG AABBCC"], 20.0))
        self.assertIn("PHONE: UNLOCKED", phone.apply_lock_state(ADDR, ["NEARBY INFO RAW: STATUS 14 FLAGS 1C TAG AABBCC"], 21.0))

    def test_new_key_period_gives_no_label(self):
        phone.apply_lock_state(ADDR, ["NEARBY INFO RAW: STATUS 14 FLAGS 1C TAG AABBCC", "HANDOFF: SEQ 0x0001, CLIPBOARD COPY NO"], 10.0)
        phone.apply_lock_state(ADDR, ["APP IN FOREGROUND: SPOTIFY (PHONE UNLOCKED)"], 10.5)
        tags = phone.apply_lock_state(ADDR, ["NEARBY INFO RAW: STATUS 1C FLAGS 1C TAG DDEEFF"], 30.0)
        self.assertFalse(any(t.startswith("PHONE:") for t in tags))

    def test_foreground_never_gives_both_labels(self):
        phone.LOCK_CAL[ADDR] = ("AABBCC", 0x00)
        tags = phone.apply_lock_state(ADDR, ["NEARBY INFO RAW: STATUS 1C FLAGS 1C TAG AABBCC",
                                             "APP IN FOREGROUND: SPOTIFY (PHONE UNLOCKED)"], 5.0)
        self.assertEqual([t for t in tags if t.startswith("PHONE:")], ["PHONE: UNLOCKED"])

    def test_cached_uuids_never_mean_foreground(self):
        pkt = {"t": 1.0, "mfg": overflow(), "uuids": [SPOTIFY]}
        self.assertTrue(any(t.startswith("APP IN FOREGROUND") for t in lock_check.decode_packet(ADDR, pkt)))
        phone.reset()
        tags = lock_check.decode_packet(ADDR, pkt, uuids_cached=True)
        self.assertFalse(any(t.startswith("APP IN FOREGROUND") or t.startswith("PHONE:") for t in tags))


class MarkLabelTests(unittest.TestCase):
    def test_free_text_labels(self):
        st = lambda label, **kw: lock_check.mark_state(label, **kw)[0]   # noqa: E731
        self.assertEqual(st("locked"), lock_check.LOCKED)
        self.assertEqual(st("Unlock"), lock_check.UNLOCKED)
        self.assertEqual(st("background, still unlocked"), lock_check.UNLOCKED)
        self.assertEqual(st("open the app"), lock_check.UNLOCKED)
        self.assertEqual(st("spotify"), lock_check.UNLOCKED)
        self.assertIsNone(st("wifi off"))
        self.assertEqual(st("wifi off", locked={"wifi off"}), lock_check.LOCKED)


class LockCheckTests(unittest.TestCase):
    def run_check(self, swapped):
        with tempfile.TemporaryDirectory() as d:
            path = build(os.path.join(d, "x.jsonl"), polarity_marks_swapped=swapped)
            lines = []
            code = lock_check.check(path, out=lines.append)
            return code, "\n".join(lines)

    def test_holds_across_key_rotation(self):
        code, report = self.run_check(False)
        self.assertEqual(code, 0, report)
        self.assertIn("Verdict: HOLDS", report)
        self.assertEqual(report.count("AGREES"), 2, report)

    def test_starting_state_mark_is_not_a_toggle(self):
        with tempfile.TemporaryDirectory() as d:
            rec = Recording(ADDR, tool="test")
            rec.started = 0.0
            for sec in range(60):
                unl = 10 <= sec < 40
                rec.add_packet(mfg=ni(0x14 if unl else 0x1C, "AABBCC", handoff=sec == 10), t=float(sec))
                if unl:
                    rec.add_packet(mfg=overflow(), uuids=[SPOTIFY], t=sec + 0.5)
            for t, label in ((3, "locked"), (14, "open spotify"), (45, "locked")):
                rec.mark(label, t=float(t))
            lines = []
            code = lock_check.check(rec.save(d), out=lines.append)
            report = "\n".join(lines)
            self.assertEqual(code, 2, report)
            self.assertIn("Toggles: 1 to unlocked, 1 to locked", report)
            self.assertIn("CONSISTENT", report)

    def test_wrong_marks_are_reported(self):
        code, report = self.run_check(True)
        self.assertEqual(code, 1, report)
        self.assertIn("DOES NOT HOLD", report)
        self.assertIn("DISAGREES", report)


if __name__ == "__main__":
    unittest.main()

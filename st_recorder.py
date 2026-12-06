"""
SignalTactics - device state recorder and analyzer.

The reverse-engineering method in one module: record EVERY advertisement of one
device while you change its state and label each change ("on", "off", "worn",
"removed", "open", "playing", anything), then let the analyzer work out which
bytes follow your labels.

Used by both front ends:
    web UI   Record button on a device (signaltactics.py /api/record/*)
    CLI      python3 record_device.py <DEVICE_ID> --labels on,off

A recording is saved as JSONL in data/recordings/: one header line, then one
line per packet and per label mark. It only ever contains the one device you
chose, so it is safe to attach to an issue.

For every field (each manufacturer company ID, each service-data UUID) and
every byte position, the analyzer reports one of:
    STATE            the byte takes one value per label, the same every time
    EVENT COUNTER    the byte only changes when you change the device, and
                     keeps climbing; the parity check tells whether odd/even
                     follows your labels
    ROLLING COUNTER  climbs on its own, also between your changes: ignore
    NOISE            changes on its own without a pattern: ignore
    BIT FLAG         one bit of an otherwise busy byte follows your labels
plus which UUIDs and fields only appear under some labels, and a drafted
decoder for the community section of decoders/passive.py.

Pure Python, standard library only.
"""
import json
import os
import re
import time
from collections import Counter, defaultdict
from datetime import datetime

FORMAT = "signaltactics-recording/1"
BASELINE = "baseline"


def _short_uuid(u):
    u = str(u).lower()
    if u.endswith("-0000-1000-8000-00805f9b34fb"):
        return u.split("-")[0][-4:].upper()
    return u.upper()


def safe_filename(text):
    """Letters, digits, '-' and '_' only."""
    return re.sub(r"[^A-Za-z0-9_-]+", "_", str(text)).strip("_")[:48] or "device"


class Recording:
    """Packets of one device plus the label marks the user made."""

    def __init__(self, device, name="", tool="", settle=1.0, labels=None):
        self.device = device
        self.name = name or ""
        self.tool = tool
        self.settle = float(settle)
        self.labels = list(labels or [])
        self.started = time.time()
        self.packets = []
        self.marks = []

    # --- recording ---------------------------------------------------------
    def add_adv(self, adv, name=None, t=None):
        """Add one advertisement (a Bleak AdvertisementData or anything alike)."""
        mfg = {f"{int(k):04X}": bytes(v).hex().upper()
               for k, v in (getattr(adv, "manufacturer_data", None) or {}).items()}
        svc = {_short_uuid(k): bytes(v).hex().upper()
               for k, v in (getattr(adv, "service_data", None) or {}).items()}
        uuids = sorted(_short_uuid(u) for u in (getattr(adv, "service_uuids", None) or []))
        self.add_packet(mfg=mfg, svc=svc, uuids=uuids, rssi=getattr(adv, "rssi", None),
                        tx=getattr(adv, "tx_power", None),
                        name=name or getattr(adv, "local_name", None) or "", t=t)

    def add_packet(self, mfg=None, svc=None, uuids=None, rssi=None, tx=None, name="", t=None):
        if name and not self.name:
            self.name = name
        self.packets.append({"t": time.time() if t is None else t, "rssi": rssi, "tx": tx,
                             "name": name or "", "mfg": dict(mfg or {}), "svc": dict(svc or {}),
                             "uuids": list(uuids or [])})

    def mark(self, label, t=None):
        label = str(label).strip().lower()
        if label:
            self.marks.append({"t": time.time() if t is None else t, "label": label})
        return label

    # --- files -------------------------------------------------------------
    def save(self, folder):
        os.makedirs(folder, exist_ok=True)
        stamp = datetime.fromtimestamp(self.started).strftime("%Y%m%d-%H%M%S")
        path = os.path.join(folder, f"recording_{safe_filename(self.name or self.device)}_{stamp}.jsonl")
        with open(path, "w", encoding="utf-8") as f:
            f.write(json.dumps({"type": "header", "format": FORMAT, "device": self.device,
                                "name": self.name, "tool": self.tool, "settle": self.settle,
                                "labels": self.labels, "started": self.started}) + "\n")
            rows = [("packet", p) for p in self.packets] + [("mark", m) for m in self.marks]
            for kind, row in sorted(rows, key=lambda r: r[1]["t"]):
                f.write(json.dumps({"type": kind, **row}) + "\n")
        return path

    @classmethod
    def load(cls, path):
        rec = None
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                kind = row.pop("type", "")
                if kind == "header":
                    rec = cls(row.get("device", ""), row.get("name", ""), row.get("tool", ""),
                              row.get("settle", 1.0), row.get("labels"))
                    rec.started = row.get("started", rec.started)
                elif rec is None:
                    raise ValueError("not a SignalTactics recording (no header line)")
                elif kind == "packet":
                    rec.packets.append(row)
                elif kind == "mark":
                    rec.marks.append(row)
        if rec is None:
            raise ValueError("empty file")
        return rec

    # --- summary -------------------------------------------------------------
    def status(self):
        return {"device": self.device, "name": self.name, "seconds": round(time.time() - self.started, 1),
                "packets": len(self.packets), "marks": [m["label"] for m in self.marks],
                "label": self.marks[-1]["label"] if self.marks else BASELINE}


# =============================================================================
# Analysis
# =============================================================================
SNAP_BACK_S = 10.0     # people press the label a few seconds AFTER the device changed
SNAP_AHEAD_S = 5.0     # ...or just before they change it


def _change_points(rec):
    """Times where a calm field changed value or first appeared.

    Fields that change all the time (rolling counters, noise) are left out, so
    they cannot attract a label.
    """
    by_field = defaultdict(list)
    for p in sorted(rec.packets, key=lambda p: p["t"]):
        for field, hx in _fields(p).items():
            by_field[field].append((p["t"], hx))
    limit = 3 * (len(rec.marks) + 1)
    first_heard = min((p["t"] for p in rec.packets), default=rec.started)
    points = set()
    for field, rows in by_field.items():
        changes = [t1 for (t0, v0), (t1, v1) in zip(rows, rows[1:]) if v1 != v0]
        if len(changes) > limit:
            continue
        points.update(changes)
        if rows[0][0] - first_heard > 3.0:      # a field that only appeared during the recording
            points.add(rows[0][0])
    return sorted(points)


def snapped_marks(rec):
    """Marks moved to the moment the device actually changed.

    Returns [(label, time_used, time_marked)]. A mark snaps back to the latest
    change point up to SNAP_BACK_S before it (never past the previous mark),
    else forward to the first change point up to SNAP_AHEAD_S after it.
    """
    if not getattr(rec, "snap", True):
        return [(m["label"], m["t"], m["t"]) for m in sorted(rec.marks, key=lambda m: m["t"])]
    points = _change_points(rec)
    out, prev = [], rec.started
    for m in sorted(rec.marks, key=lambda m: m["t"]):
        t = m["t"]
        back = [c for c in points if max(prev, t - SNAP_BACK_S) < c <= t]
        ahead = [c for c in points if t < c <= t + SNAP_AHEAD_S]
        used = back[-1] if back else (ahead[0] if ahead else t)
        out.append((m["label"], used, t))
        prev = used
    return out


def _segments(rec):
    """[(label, start, end)] from the (snapped) marks; before the first mark is 'baseline'."""
    end_t = max([p["t"] for p in rec.packets] + [m["t"] for m in rec.marks] + [rec.started]) + 1
    bounds = [(BASELINE, rec.started)] + [(label, used) for label, used, _ in snapped_marks(rec)]
    segs = []
    for i, (label, start) in enumerate(bounds):
        stop = bounds[i + 1][1] if i + 1 < len(bounds) else end_t
        if stop > start:
            segs.append((label, start, stop))
    return segs


def _fields(packet):
    out = {f"MFG 0x{cid}": hx for cid, hx in packet.get("mfg", {}).items()}
    out.update({f"SVC 0x{u}" if len(u) == 4 else f"SVC {u}": hx for u, hx in packet.get("svc", {}).items()})
    return out


def _is_climbing(values):
    """True if consecutive distinct values mostly step upwards (mod 256)."""
    steps = [(b - a) % 256 for a, b in zip(values, values[1:]) if a != b]
    return bool(steps) and sum(1 for s in steps if 0 < s < 128) >= 0.8 * len(steps)


def analyze(rec, company_names=None):
    """Analyze a Recording. Returns a dict (see format_report for the text)."""
    company_names = company_names or {}
    segs = _segments(rec)
    labelled = [s for s in segs if s[0] != BASELINE]
    snaps = snapped_marks(rec)
    mark_times = [used for _, used, _ in snaps]

    def seg_of(t):
        for i, (label, start, stop) in enumerate(segs):
            if start <= t < stop:
                return i
        return len(segs) - 1

    seg_count = Counter(label for label, _, _ in segs)
    result = {"device": rec.device, "name": rec.name, "packets": len(rec.packets),
              "seconds": round((max([p["t"] for p in rec.packets], default=rec.started)) - rec.started, 1),
              "segments": [{"label": l, "start": round(s - rec.started, 1), "end": round(e - rec.started, 1)}
                           for l, s, e in segs],
              "labels": dict(seg_count), "fields": [], "uuids": {}, "drafts": [], "warnings": [],
              "snaps": [{"label": l, "marked": round(m - rec.started, 1), "used": round(u - rec.started, 1)}
                        for l, u, m in snaps if abs(u - m) >= 0.3]}
    if not rec.packets:
        result["warnings"].append("No packets were recorded. Is the device in range and advertising?")
        return result
    if not labelled:
        result["warnings"].append("No labels were marked: change the device and mark each change.")
    for label, n in seg_count.items():
        if label != BASELINE and n < 2:
            result["warnings"].append(f"'{label}' was marked only once: repeat each change at least twice "
                                      f"to tell a state from a counter.")

    # Packets per field, with their segment, skipping the settle time after each mark.
    per_field = defaultdict(list)            # field -> [(t, seg_index, bytes)]
    presence = defaultdict(lambda: defaultdict(int))
    packets_in_seg = Counter()
    for p in rec.packets:
        si = seg_of(p["t"])
        settled = p["t"] - segs[si][1] >= rec.settle or segs[si][0] == BASELINE
        packets_in_seg[si] += 1
        for field, hx in _fields(p).items():
            try:
                data = bytes.fromhex(hx)
            except ValueError:
                continue
            per_field[field].append((p["t"], si, data, settled))
            presence[field][si] += 1

    for field in sorted(per_field):
        rows = per_field[field]
        segs_with = sorted(presence[field])
        labels_with = sorted({segs[i][0] for i in segs_with})
        f = {"field": field, "company": company_names.get(field.split("0x")[-1], "") if field.startswith("MFG") else "",
             "packets": len(rows), "lengths": sorted({len(r[2]) for r in rows}),
             "present_in": labels_with, "bytes": []}
        # Share of each label's packets that carry this field.
        share = {}
        for label in sorted({l for l, _, _ in segs}):
            idx = [i for i, sg in enumerate(segs) if sg[0] == label]
            total = sum(packets_in_seg[i] for i in idx)
            if total:
                share[label] = sum(presence[field][i] for i in idx) / total
        f["share"] = {l: round(v, 2) for l, v in share.items()}
        strong = [l for l, v in share.items() if v >= 0.25]
        if len(share) > 1 and len(strong) < len(share):
            f["only_in"] = strong
        max_len = max(len(r[2]) for r in rows)
        for i in range(max_len):
            seq = [(t, si, d[i], st) for t, si, d, st in rows if len(d) > i]
            values = [v for _, _, v, _ in seq]
            info = {"index": i, "values": sorted({f"{v:02X}" for v in values})}
            if len(set(values)) == 1:
                info["kind"] = "constant"
                f["bytes"].append(info)
                continue
            # Which segment does each change fall in, and is it right after a mark?
            changes, at_mark = 0, 0
            for (t0, s0, v0, _), (t1, s1, v1, _) in zip(seq, seq[1:]):
                if v1 != v0:
                    changes += 1
                    if s1 != s0 or any(t0 <= mt <= t1 + 0.001 or 0 <= t1 - mt <= rec.settle + 3 for mt in mark_times):
                        at_mark += 1
            # Dominant settled value per segment.
            seg_vals = {}
            for si in sorted({s for _, s, _, _ in seq}):
                vals = [v for _, s, v, st in seq if s == si and st] or [v for _, s, v, _ in seq if s == si]
                c = Counter(vals)
                top, n = c.most_common(1)[0]
                seg_vals[si] = (top, n / len(vals))
            by_label = defaultdict(list)
            for si, (top, share) in seg_vals.items():
                by_label[segs[si][0]].append((top, share))
            label_value = {}
            consistent = True
            for label, tops in by_label.items():
                vals = {t for t, _ in tops}
                if len(vals) != 1 or min(s for _, s in tops) < 0.8:
                    consistent = False
                label_value[label] = vals
            # The labelled states must differ from each other (the baseline alone does not count).
            judged = {l: v for l, v in label_value.items() if l != BASELINE} if len(
                [l for l in label_value if l != BASELINE]) > 1 else label_value
            distinct = len({next(iter(v)) for v in judged.values() if len(v) == 1}) > 1
            changes_only_at_marks = changes > 0 and at_mark >= 0.8 * changes
            ordered = [seg_vals[si][0] for si in sorted(seg_vals)]
            n_values = len(set(ordered))
            # Proof of a state: some label came back with the same value again.
            repeated = any(len(tops) >= 2 for l, tops in by_label.items() if l != BASELINE)
            if consistent and distinct and changes_only_at_marks and n_values == 2 and not repeated:
                # One change only: a state and a counter look exactly alike.
                info["kind"] = "moved"
                info["map"] = {l: f"{next(iter(v)):02X}" for l, v in label_value.items()}
            elif consistent and distinct and changes_only_at_marks and (repeated or n_values > 2) \
                    and not (n_values > 2 and _is_climbing(ordered)):
                info["kind"] = "state"
                info["map"] = {l: f"{next(iter(v)):02X}" for l, v in label_value.items()}
            elif changes_only_at_marks and n_values > 2 and _is_climbing(values):
                info["kind"] = "event counter"
                info["sequence"] = [f"{v:02X}" for k, v in enumerate(ordered) if k == 0 or v != ordered[k - 1]]
                parity = defaultdict(set)
                for si, (top, _) in seg_vals.items():
                    if segs[si][0] != BASELINE:
                        parity[segs[si][0]].add(top % 2)
                if parity and all(len(p) == 1 for p in parity.values()) and len({next(iter(p)) for p in parity.values()}) == len(parity) > 1:
                    info["parity"] = {l: ("odd" if next(iter(p)) else "even") for l, p in parity.items()}
            elif _is_climbing(values):
                info["kind"] = "rolling counter"
            else:
                info["kind"] = "noise" if changes > len(seg_vals) else "changes"
                info["seg_values"] = {segs[si][0] + f"#{k}": f"{v:02X}" for k, (si, (v, _)) in enumerate(sorted(seg_vals.items()))}
            # A bit that follows the labels inside an otherwise busy byte.
            if info["kind"] in ("noise", "changes") and labelled:
                for bit in range(8):
                    per_label_bit = defaultdict(set)
                    stable = True
                    for si in seg_vals:
                        if segs[si][0] == BASELINE:
                            continue
                        bits = [(v >> bit) & 1 for _, s, v, st in seq if s == si and st] or \
                               [(v >> bit) & 1 for _, s, v, _ in seq if s == si]
                        top, n = Counter(bits).most_common(1)[0]
                        if n / len(bits) < 0.9:
                            stable = False
                            break
                        per_label_bit[segs[si][0]].add(top)
                    if stable and len(per_label_bit) > 1 and all(len(b) == 1 for b in per_label_bit.values()) \
                            and len({next(iter(b)) for b in per_label_bit.values()}) > 1:
                        info.setdefault("bit_flags", []).append(
                            {"bit": bit, "map": {l: next(iter(b)) for l, b in per_label_bit.items()}})
            f["bytes"].append(info)
        result["fields"].append(f)

    # Service UUIDs per label.
    uuids_by_label = defaultdict(set)
    for p in rec.packets:
        si = seg_of(p["t"])
        if segs[si][0] == BASELINE or p["t"] - segs[si][1] >= rec.settle:
            uuids_by_label[segs[si][0]].update(p.get("uuids", []))
    every = set.intersection(*uuids_by_label.values()) if uuids_by_label else set()
    only = {}
    for l, u in uuids_by_label.items():
        others = set().union(*[v for k, v in uuids_by_label.items() if k != l]) if len(uuids_by_label) > 1 else set()
        if u - others:
            only[l] = sorted(u - others)
    result["uuids"] = {"always": sorted(every), "only": only}

    result["drafts"] = _draft_decoders(result, rec)
    return result


def _tag_for(label):
    l = label.lower()
    if l in ("on", "off", "standby", "deep standby", "sleep", "asleep", "awake"):
        return f"POWER: {label.upper()}"
    return f"STATUS: {label.upper()}"


def _draft_decoders(result, rec):
    """One drafted decoder per manufacturer field: a run of STATE bytes as one
    signature if there is one, otherwise an EVENT COUNTER whose parity follows
    the labels."""
    drafts = []
    name = rec.name or rec.device
    fn = "decode_" + (safe_filename(name).lower()[:30] or "device")
    for f in result["fields"]:
        if not f["field"].startswith("MFG 0x"):
            continue
        cid = f["field"].split("0x")[1]
        head = [f'@passive_decoder(company_id="{cid}", name="{name}")', f"def {fn}(ctx):"]
        states = [b for b in f["bytes"] if b["kind"] == "state"]
        unproven = False
        if not states:
            states = [b for b in f["bytes"] if b["kind"] == "moved"]
            unproven = bool(states)
        if states:
            runs, cur = [], [states[0]]             # the longest run of adjacent bytes wins
            for b in states[1:]:
                if b["index"] == cur[-1]["index"] + 1:
                    cur.append(b)
                else:
                    runs.append(cur)
                    cur = [b]
            runs.append(cur)
            run = max(runs, key=len)
            lo, hi = run[0]["index"], run[-1]["index"]
            labels = [l for l in run[0]["map"] if l != BASELINE]
            sig = {l: "".join(b["map"].get(l, "??") for b in run) for l in labels}
            where = f"byte {lo}" if lo == hi else f"bytes {lo}-{hi}"
            note = " UNCONFIRMED: seen with one change only." if unproven else ""
            lines = head + [f'    """{name}: state from {where}.{note} Contributed by: @your-github-handle"""',
                            f'    sig = mfg_payload(ctx, "{cid}")[{2 * lo}:{2 * hi + 2}]']
            for k, l in enumerate(sorted(labels)):
                lines.append(f'    {"if" if k == 0 else "elif"} sig == "{sig[l]}":')
                lines.append(f'        ctx["intel"].append("{_tag_for(l)}")')
            drafts.append("\n".join(lines))
            continue
        flag = next(((b, bf) for b in f["bytes"] for bf in b.get("bit_flags", [])
                     if len([l for l in bf["map"] if l != BASELINE]) == 2), None)
        if flag:
            b, bf = flag
            i, bit = b["index"], bf["bit"]
            one = [l for l, v in bf["map"].items() if v == 1 and l != BASELINE][0]
            zero = [l for l, v in bf["map"].items() if v == 0 and l != BASELINE][0]
            drafts.append("\n".join(head + [
                f'    """{name}: bit {bit} of byte {i}; 1 = {one}, 0 = {zero}. Contributed by: @your-github-handle"""',
                f'    b = mfg_payload(ctx, "{cid}")[{2 * i}:{2 * i + 2}]',
                "    if b:",
                f'        ctx["intel"].append("{_tag_for(one)}" if (int(b, 16) >> {bit}) & 1 else "{_tag_for(zero)}")']))
            continue
        for b in f["bytes"]:
            par = b.get("parity") or {}
            odd = [l for l, p in par.items() if p == "odd"]
            even = [l for l, p in par.items() if p == "even"]
            if b["kind"] == "event counter" and len(odd) == 1 and len(even) == 1:
                i = b["index"]
                drafts.append("\n".join(head + [
                    f'    """{name}: byte {i} counts state changes; odd = {odd[0]}, even = {even[0]}.',
                    '    Contributed by: @your-github-handle"""',
                    f'    b = mfg_payload(ctx, "{cid}")[{2 * i}:{2 * i + 2}]',
                    "    if b:",
                    f'        ctx["intel"].append("{_tag_for(odd[0])}" if int(b, 16) % 2 else "{_tag_for(even[0])}")']))
                break
    return drafts


def format_report(res):
    """Plain-text report for the CLI and the web UI."""
    out = []
    labels = ", ".join(f"{l} x{n}" for l, n in res["labels"].items() if l != BASELINE) or "none"
    out.append(f"RECORDING  {res['name'] or res['device']}  ({res['device']})")
    out.append(f"           {res['seconds']} s, {res['packets']} packets, labels: {labels}")
    timeline = "  ".join(f"{s['label']}@{s['start']}s" for s in res["segments"])
    out.append(f"           timeline: {timeline}")
    for sn in res.get("snaps", []):
        how = "before" if sn["used"] < sn["marked"] else "after"
        out.append(f"  '{sn['label']}' marked at {sn['marked']} s; the device changed {abs(sn['marked'] - sn['used']):.1f} s "
                   f"{how}, at {sn['used']} s: using that")
    for w in res["warnings"]:
        out.append(f"  NOTE: {w}")
    for f in res["fields"]:
        company = f" ({f['company']})" if f.get("company") else ""
        lens = "/".join(str(n) for n in f["lengths"])
        out.append("")
        out.append(f"{f['field']}{company}, {lens} bytes, {f['packets']} packets")
        if f.get("only_in"):
            shares = ", ".join(f"{l} {int(round(v * 100))}%" for l, v in sorted(f.get("share", {}).items()))
            out.append(f"  only seen under: {', '.join(f['only_in']) or 'none'}   (share of packets: {shares})")
        constant = [b for b in f["bytes"] if b["kind"] == "constant"]
        for b in f["bytes"]:
            i, k = b["index"], b["kind"]
            if k == "constant":
                continue
            if k == "state":
                m = ", ".join(f"{l} = {v}" for l, v in sorted(b["map"].items()))
                out.append(f"  byte {i:<3} STATE            {m}")
            elif k == "moved":
                m = ", ".join(f"{l} = {v}" for l, v in sorted(b["map"].items()))
                out.append(f"  byte {i:<3} MOVED WITH YOU   {m}  (one change only: state or counter? repeat it to tell)")
            elif k == "event counter":
                out.append(f"  byte {i:<3} EVENT COUNTER    {' -> '.join(b['sequence'])} (changes only when you change the device)")
                if b.get("parity"):
                    m = ", ".join(f"{l} = {p}" for l, p in sorted(b["parity"].items()))
                    out.append(f"           parity follows your labels: {m}")
                    out.append("           (parity only holds while you see every change: a device that also changes by")
                    out.append("            itself shifts it. Check it in a second recording before trusting it.)")
            elif k == "rolling counter":
                out.append(f"  byte {i:<3} ROLLING COUNTER  climbs on its own: ignore")
            elif k == "noise":
                out.append(f"  byte {i:<3} NOISE            changes on its own: ignore")
            else:
                m = ", ".join(f"{l}={v}" for l, v in b.get("seg_values", {}).items())
                out.append(f"  byte {i:<3} CHANGES          not consistent with the labels yet: {m}")
            for bf in b.get("bit_flags", []):
                m = ", ".join(f"{l} = {v}" for l, v in sorted(bf["map"].items()))
                out.append(f"           bit {bf['bit']} follows your labels: {m}")
        if constant and len(constant) == len(f["bytes"]):
            out.append("  all bytes constant: " + " ".join(b["values"][0] for b in constant))
        elif constant:
            out.append("  constant: " + ", ".join(f"byte {b['index']} = {b['values'][0]}" for b in constant))
    u = res.get("uuids") or {}
    if u.get("always") or u.get("only"):
        out.append("")
        out.append("SERVICE UUIDS")
        if u.get("always"):
            out.append(f"  always: {', '.join(u['always'])}")
        for l, ids in sorted((u.get("only") or {}).items()):
            out.append(f"  only under {l}: {', '.join(ids)}")
    if res.get("drafts"):
        out.append("")
        out.append("DRAFT DECODER (paste into the COMMUNITY DECODERS section of decoders/passive.py,")
        out.append("check it against a second recording before opening a pull request)")
        for d in res["drafts"]:
            out.append("")
            out.extend("  " + line for line in d.splitlines())
    return "\n".join(out)

#!/usr/bin/env python3
"""
SignalTactics - record one device while you change its state (CLI).

    python3 record_device.py <DEVICE_ID>
    python3 record_device.py <DEVICE_ID> --labels on,off      (optional 1/2 shortcuts)
    python3 record_device.py --analyze data/recordings/recording_<...>.jsonl

While it records, change the device, then type what it is doing now and Enter:
    any word      on, off, worn, removed, open, playing, charging... anything
    1, 2, ...     shortcuts for the labels given with --labels
    s             stop, save and analyze

Marking a few seconds late is fine: the analysis moves each label to the
moment the device actually changed.

Do each change at least twice (on, off, on, off) so the analysis can tell a
state byte from a counter. Every packet of that one device is saved to
data/recordings/, so the file is safe to attach to an issue.

The same recorder is in the web UI (Record button on a selected device).
"""
import argparse
import asyncio
import os
import platform
import sys
import threading
import time

from st_config import MFG_DICT, RECORDING_DIR
import st_recorder


def _print_report(rec):
    print()
    print(st_recorder.format_report(st_recorder.analyze(rec, MFG_DICT)))


async def record(device_id, labels, seconds, settle):
    from bleak import BleakScanner

    target = device_id.upper()
    rec = st_recorder.Recording(target, tool="record_device.py", settle=settle, labels=labels)
    last = {}

    def on_adv(device, adv):
        if device.address.upper() != target:
            return
        rec.add_adv(adv, name=device.name)
        p = rec.packets[-1]
        sig = (tuple(sorted(p["mfg"].items())), tuple(sorted(p["svc"].items())), tuple(p["uuids"]))
        if sig != last.get("sig"):                      # print only what changed
            last["sig"] = sig
            stamp = time.strftime("%H:%M:%S")
            parts = [f"MFG {k}: {v}" for k, v in p["mfg"].items()] + \
                    [f"SVC {k}: {v}" for k, v in p["svc"].items()]
            if p["uuids"]:
                parts.append("UUIDs " + ",".join(p["uuids"]))
            print(f"  [{stamp}] {p['rssi']} dBm  " + "  ".join(parts))

    if platform.system() == "Linux":
        scanner = BleakScanner(detection_callback=on_adv, scanning_mode="active",
                               bluez={"filters": {"Transport": "auto", "DuplicateData": True}})
    else:
        scanner = BleakScanner(detection_callback=on_adv)

    shortcuts = "  ".join(f"{i + 1} = {l}" for i, l in enumerate(labels))
    print(f"Recording {target}. Change the device, then type what you did and press Enter.")
    if shortcuts:
        print(f"Shortcuts: {shortcuts}   (any other word is a label too)   s = stop")
    else:
        print("After each change, type what the device is doing now (on, off, worn, open, ...).   s = stop")
    print("Do each change at least twice. Marking a few seconds late is fine.\n")

    loop = asyncio.get_running_loop()
    lines = asyncio.Queue()

    def read_stdin():                                    # daemon thread: never blocks the exit
        for raw in sys.stdin:
            loop.call_soon_threadsafe(lines.put_nowait, raw)
        loop.call_soon_threadsafe(lines.put_nowait, "")
    threading.Thread(target=read_stdin, daemon=True).start()

    await scanner.start()
    deadline = time.time() + seconds if seconds else None
    try:
        while True:
            timeout = None if deadline is None else max(0.1, deadline - time.time())
            try:
                line = await asyncio.wait_for(lines.get(), timeout)
            except asyncio.TimeoutError:
                print("Time is up.")
                break
            if line == "":                               # stdin closed
                break
            word = line.strip().lower()
            if not word:
                continue
            if word in ("s", "stop", "q", "quit"):
                break
            if word.isdigit() and 1 <= int(word) <= len(labels):
                word = labels[int(word) - 1]
            label = rec.mark(word)
            print(f"  >>> {label.upper()} marked at {time.strftime('%H:%M:%S')}  ({len(rec.packets)} packets so far)")
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\nStopped.")
    finally:
        try:
            await scanner.stop()
        except Exception:
            pass
        _finish(rec, target)


def _finish(rec, target):
    if not rec.packets:
        print(f"\nNo packets from {target}. Check the ID (macOS shows a UUID, not a MAC) and that it is in range.")
        return
    path = rec.save(RECORDING_DIR)
    print(f"\nSaved {len(rec.packets)} packets and {len(rec.marks)} labels to {path}")
    _print_report(rec)


def main():
    ap = argparse.ArgumentParser(description="Record one Bluetooth device while you change its state, "
                                             "then find which bytes follow your labels.")
    ap.add_argument("device", nargs="?", help="device MAC (Linux/Windows) or CoreBluetooth UUID (macOS)")
    ap.add_argument("--labels", default="",
                    help="optional comma-separated labels for 1/2/3 shortcuts, e.g. on,off or worn,removed")
    ap.add_argument("--seconds", type=float, default=0, help="stop by itself after this many seconds")
    ap.add_argument("--settle", type=float, default=1.0,
                    help="seconds after each label to ignore while the device switches (default 1.0)")
    ap.add_argument("--analyze", metavar="FILE", help="analyze a saved recording instead of recording")
    args = ap.parse_args()

    if args.analyze:
        rec = st_recorder.Recording.load(args.analyze)
        if args.settle != 1.0:
            rec.settle = args.settle
        _print_report(rec)
        return
    if not args.device:
        ap.error("give a DEVICE_ID to record, or --analyze FILE")
    labels = [l.strip().lower() for l in args.labels.split(",") if l.strip()]
    try:
        asyncio.run(record(args.device, labels, args.seconds, args.settle))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

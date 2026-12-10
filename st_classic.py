"""
SignalTactics - Bluetooth Classic (BR/EDR) discovery on every platform.

BLE devices broadcast advertisements anyone can hear. A Classic device only
shows itself when someone transmits an INQUIRY and the device is discoverable.
This module runs that inquiry where the scanning library (Bleak, BLE only)
cannot:

    Linux / WLAN Pi  BlueZ already interleaves a Classic inquiry with BLE
                     scanning in LIVE mode, so nothing extra is needed here.
    macOS            IOBluetooth's IOBluetoothDeviceInquiry (via PyObjC):
                     name, address, Class of Device and RSSI.
    Windows          The Win32 Bluetooth API (BluetoothFindFirstDevice with
                     fIssueInquiry) via ctypes: name, address and Class of
                     Device. This API does not report RSSI.

It also holds the Class of Device decoder shared by all platforms.

An inquiry TRANSMITS: ID packets hopping across 32 channels spread over the
whole 2.4 GHz band, at full power and without adaptive frequency hopping. It
is clearly visible on a spectrum analyzer and can disturb nearby Wi-Fi. It only
ever runs during ACTIVE BURST, never in the background.

The inquiry always runs in a short-lived CHILD PROCESS (this file run with
--inquiry). The OS Bluetooth frameworks are native code: if one of them
crashes (as IOBluetooth on recent macOS can, from its own Bluetooth thread),
only the child dies and the scanner keeps running.

inquiry() returns a list of dicts:
    {"address": "AA:BB:CC:DD:EE:FF", "name": str, "cod": int,
     "rssi": int or None, "connected": bool, "source": str}
"""
import asyncio
import importlib.util
import json
import os
import platform
import sys
import time
from datetime import datetime, timedelta, timezone

SYSTEM = platform.system()

# =============================================================================
# Class of Device (CoD) decoder, Bluetooth Assigned Numbers section 2.8
# =============================================================================
_MAJOR = {
    1: ("Computer", "computer"), 2: ("Phone", "phone"),
    3: ("Network Access Point", "network-wireless"), 4: ("Audio/Video", "audio-headset"),
    5: ("Peripheral", "input-keyboard"), 6: ("Imaging", "camera"),
    7: ("Wearable", "wearable"), 8: ("Toy", "multimedia-player"),
    9: ("Health Device", "network-wireless"),
}
_MINOR_COMPUTER = {1: "Desktop", 2: "Server", 3: "Laptop", 4: "Handheld PC", 5: "Palm PC",
                   6: "Wearable Computer", 7: "Tablet"}
_MINOR_PHONE = {1: "Cellular Phone", 2: "Cordless Phone", 3: "Smartphone", 4: "Modem / Gateway",
                5: "ISDN Access"}
_MINOR_AV = {1: "Headset", 2: "Hands-free", 4: "Microphone", 5: "Loudspeaker", 6: "Headphones",
             7: "Portable Audio", 8: "Car Audio", 9: "Set-top Box", 10: "HiFi Audio", 11: "VCR",
             12: "Video Camera", 13: "Camcorder", 14: "Video Monitor",
             15: "Video Display and Loudspeaker", 16: "Video Conferencing", 18: "Gaming / Toy"}
_MINOR_WEARABLE = {1: "Wristwatch", 2: "Pager", 3: "Jacket", 4: "Helmet", 5: "Glasses"}
_MINOR_HEALTH = {1: "Blood Pressure Monitor", 2: "Thermometer", 3: "Weighing Scale",
                 4: "Glucose Meter", 5: "Pulse Oximeter", 6: "Heart Rate Monitor",
                 7: "Health Data Display"}
_AV_ICONS = {5: "audio-card", 6: "audio-headphones", 9: "video-display", 14: "video-display",
             15: "video-display"}
_SERVICES = [(13, "Limited Discoverable"), (16, "Positioning"), (17, "Networking"),
             (18, "Rendering"), (19, "Capturing"), (20, "Object Transfer"), (21, "Audio"),
             (22, "Telephony"), (23, "Information")]


def classic_type(cod):
    """Class of Device -> (label, icon, services list). Empty label if unknown."""
    try:
        cod = int(cod)
    except (TypeError, ValueError):
        return "", "", []
    if cod <= 0:
        return "", "", []
    major = (cod >> 8) & 0x1F
    minor = (cod >> 2) & 0x3F
    label, icon = _MAJOR.get(major, ("", ""))
    detail = ""
    if major == 1:
        detail = _MINOR_COMPUTER.get(minor, "")
    elif major == 2:
        detail = _MINOR_PHONE.get(minor, "")
    elif major == 4:
        detail = _MINOR_AV.get(minor, "")
        icon = _AV_ICONS.get(minor, icon)
    elif major == 5:
        kind = (minor >> 4) & 0x3
        detail = {1: "Keyboard", 2: "Pointing Device", 3: "Keyboard / Pointing Combo"}.get(kind, "")
        if kind == 2:
            icon = "input-mouse"
    elif major == 7:
        detail = _MINOR_WEARABLE.get(minor, "")
    elif major == 9:
        detail = _MINOR_HEALTH.get(minor, "")
    services = [name for bit, name in _SERVICES if cod & (1 << bit)]
    return (detail or label), icon, services


def classic_tags(cod):
    """Intel tags for a Classic device with this Class of Device."""
    tags = ["BT CLASSIC"]
    label, _, services = classic_type(cod)
    if label:
        # The class the device declares itself (Class of Device), never guessed.
        tags.append("CLASSIC CLASS: " + label)
    if services:
        tags.append("CLASSIC SERVICES: " + ", ".join(services))
    return tags


def normalise_address(addr):
    """'aa-bb-cc-dd-ee-ff' or 'aabbccddeeff' -> 'AA:BB:CC:DD:EE:FF'."""
    hexd = "".join(c for c in str(addr) if c in "0123456789abcdefABCDEF").upper()
    if len(hexd) != 12:
        return str(addr).upper()
    return ":".join(hexd[i:i + 2] for i in range(0, 12, 2))


# =============================================================================
# Platform backends
# =============================================================================
_LOCK = None


def available():
    """(True, how) if this platform can run a Classic inquiry here, else (False, why)."""
    if SYSTEM == "Linux":
        return True, "BlueZ (interleaved with BLE in LIVE mode)"
    if SYSTEM == "Darwin":
        # Only check that it is installed: never load IOBluetooth into the
        # scanner process itself (the child process does that).
        if importlib.util.find_spec("IOBluetooth") is not None:
            return True, "IOBluetooth"
        return False, ("Classic inquiry on macOS needs one extra package: "
                       "pip install pyobjc-framework-IOBluetooth")
    if SYSTEM == "Windows":
        try:
            _win_dll()
            return True, "Windows Bluetooth API"
        except Exception as e:
            return False, f"Windows Bluetooth API not available: {e}"
    return False, f"Classic inquiry is not supported on {SYSTEM}"


async def inquiry(seconds=10):
    """Run one Classic inquiry in a child process.

    Returns None on Linux (BlueZ handles Classic itself), otherwise a list.
    Concurrent calls wait for the running inquiry instead of starting another.
    """
    global _LOCK
    if SYSTEM == "Linux":
        return None
    if SYSTEM not in ("Darwin", "Windows"):
        raise RuntimeError(f"Classic inquiry is not supported on {SYSTEM}")
    if _LOCK is None:
        _LOCK = asyncio.Lock()
    async with _LOCK:
        return await _run_child(seconds)


_RESULT_MARK = "ST_CLASSIC_RESULT "


async def _run_child(seconds, script=None):
    """Run `python st_classic.py --inquiry N` and parse its one-line JSON result."""
    script = script or os.path.abspath(__file__)
    proc = await asyncio.create_subprocess_exec(
        sys.executable, script, "--inquiry", str(int(seconds)),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout=seconds + 40)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise RuntimeError("the inquiry did not finish in time and was stopped")
    for line in reversed(out.decode("utf-8", "replace").splitlines()):
        if line.startswith(_RESULT_MARK):
            res = json.loads(line[len(_RESULT_MARK):])
            if not res.get("ok"):
                raise RuntimeError(res.get("error") or "unknown error")
            return res.get("devices") or []
    rc = proc.returncode
    how = f"signal {-rc}" if rc is not None and rc < 0 else f"exit code {rc}"
    tail = err.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
    raise RuntimeError(f"the operating system's Bluetooth framework crashed during the "
                       f"inquiry ({how}); the scanner kept running. {tail[0]}".strip())


def _child_main(argv):
    """Entry point of the child process: one inquiry, one JSON line, exit."""
    try:
        seconds = int(argv[argv.index("--inquiry") + 1])
    except (ValueError, IndexError):
        seconds = 10
    try:
        if SYSTEM == "Darwin":
            recs = _mac_inquiry(seconds)
        elif SYSTEM == "Windows":
            recs = _win_inquiry(seconds)
        else:
            recs = []
        out = {"ok": True, "devices": recs}
    except Exception as e:
        out = {"ok": False, "error": f"{type(e).__name__}: {e}"}
    sys.stdout.write(_RESULT_MARK + json.dumps(out) + "\n")
    sys.stdout.flush()
    # Exit at once, without tearing objects down: the OS framework may still
    # deliver late callbacks to the inquiry, which must never meet freed memory.
    os._exit(0)


# --- macOS: IOBluetoothDeviceInquiry -----------------------------------------
_MAC_DELEGATE = None
_MAC_STATE = {"found": {}, "done": False}
_MAC_KEEP = []   # strong references: IOBluetooth calls back into these late


def _mac_record(device):
    try:
        addr = normalise_address(device.addressString())
    except Exception:
        return None
    name = ""
    try:
        name = str(device.name() or "")
    except Exception:
        pass
    cod = 0
    try:
        cod = int(device.classOfDevice() or 0)
    except Exception:
        pass
    rssi = None
    try:
        r = int(device.rawRSSI())
        rssi = r if -127 < r < 0 else None   # 127 / 0 mean "no reading"
    except Exception:
        pass
    return {"address": addr, "name": name, "cod": cod, "rssi": rssi,
            "connected": False, "source": "IOBluetooth inquiry"}


def _mac_delegate_class():
    global _MAC_DELEGATE
    if _MAC_DELEGATE is not None:
        return _MAC_DELEGATE
    import objc
    from Foundation import NSObject

    class SignalTacticsInquiryDelegate(NSObject):
        @objc.typedSelector(b"v@:@@")
        def deviceInquiryDeviceFound_device_(self, sender, device):
            rec = _mac_record(device)
            if rec:
                _MAC_STATE["found"][rec["address"]] = rec

        @objc.typedSelector(b"v@:@@I")
        def deviceInquiryDeviceNameUpdated_device_devicesRemaining_(self, sender, device, remaining):
            rec = _mac_record(device)
            if rec:
                _MAC_STATE["found"][rec["address"]] = rec

        @objc.typedSelector(b"v@:@iZ")
        def deviceInquiryComplete_error_aborted_(self, sender, error, aborted):
            _MAC_STATE["done"] = True

    _MAC_DELEGATE = SignalTacticsInquiryDelegate
    return _MAC_DELEGATE


def _mac_inquiry(seconds):
    import IOBluetooth
    from Foundation import NSDate, NSDefaultRunLoopMode, NSRunLoop

    _MAC_STATE["found"] = {}
    _MAC_STATE["done"] = False
    delegate = _mac_delegate_class().alloc().init()
    inq = IOBluetooth.IOBluetoothDeviceInquiry.inquiryWithDelegate_(delegate)
    _MAC_KEEP.append((inq, delegate))
    inq.setInquiryLength_(max(1, min(int(seconds), 60)))
    inq.setUpdateNewDeviceNames_(True)
    rc = inq.start()
    if rc != 0:
        raise RuntimeError(f"IOBluetooth inquiry did not start (IOReturn {rc}); is Bluetooth on?")
    # Keep the run loop turning while the inquiry runs (older macOS delivers the
    # delegate calls here; newer macOS uses its own Bluetooth queue). Name
    # lookups run after the inquiry itself, hence the extra time.
    deadline = time.time() + seconds + 10
    loop = NSRunLoop.currentRunLoop()
    while not _MAC_STATE["done"] and time.time() < deadline:
        loop.runMode_beforeDate_(NSDefaultRunLoopMode, NSDate.dateWithTimeIntervalSinceNow_(0.25))
    if not _MAC_STATE["done"]:
        try:
            inq.stop()
        except Exception:
            pass
    # Belt and braces: the inquiry object also keeps its own list.
    try:
        for device in (inq.foundDevices() or []):
            rec = _mac_record(device)
            if rec and rec["address"] not in _MAC_STATE["found"]:
                _MAC_STATE["found"][rec["address"]] = rec
    except Exception:
        pass
    return list(_MAC_STATE["found"].values())


# --- Windows: BluetoothFindFirstDevice with fIssueInquiry ----------------------
_WIN = None


def _win_dll():
    """Load the Win32 Bluetooth API and declare the structures and functions."""
    global _WIN
    if _WIN is not None:
        return _WIN
    import ctypes
    from ctypes import wintypes

    class SYSTEMTIME(ctypes.Structure):
        _fields_ = [(n, wintypes.WORD) for n in ("wYear", "wMonth", "wDayOfWeek", "wDay",
                                                  "wHour", "wMinute", "wSecond", "wMilliseconds")]

    class SEARCH_PARAMS(ctypes.Structure):      # BLUETOOTH_DEVICE_SEARCH_PARAMS
        _fields_ = [("dwSize", wintypes.DWORD),
                    ("fReturnAuthenticated", wintypes.BOOL),
                    ("fReturnRemembered", wintypes.BOOL),
                    ("fReturnUnknown", wintypes.BOOL),
                    ("fReturnConnected", wintypes.BOOL),
                    ("fIssueInquiry", wintypes.BOOL),
                    ("cTimeoutMultiplier", ctypes.c_ubyte),   # units of 1.28 s, max 48
                    ("hRadio", wintypes.HANDLE)]

    class DEVICE_INFO(ctypes.Structure):        # BLUETOOTH_DEVICE_INFO
        _fields_ = [("dwSize", wintypes.DWORD),
                    ("Address", ctypes.c_ulonglong),           # BLUETOOTH_ADDRESS union
                    ("ulClassofDevice", wintypes.ULONG),
                    ("fConnected", wintypes.BOOL),
                    ("fRemembered", wintypes.BOOL),
                    ("fAuthenticated", wintypes.BOOL),
                    ("stLastSeen", SYSTEMTIME),
                    ("stLastUsed", SYSTEMTIME),
                    ("szName", ctypes.c_wchar * 248)]

    dll = None
    for libname in ("BluetoothApis.dll", "bthprops.cpl"):
        try:
            dll = ctypes.WinDLL(libname, use_last_error=True)
            break
        except OSError:
            continue
    if dll is None:
        raise OSError("neither BluetoothApis.dll nor bthprops.cpl could be loaded")
    dll.BluetoothFindFirstDevice.restype = wintypes.HANDLE
    dll.BluetoothFindFirstDevice.argtypes = [ctypes.POINTER(SEARCH_PARAMS), ctypes.POINTER(DEVICE_INFO)]
    dll.BluetoothFindNextDevice.restype = wintypes.BOOL
    dll.BluetoothFindNextDevice.argtypes = [wintypes.HANDLE, ctypes.POINTER(DEVICE_INFO)]
    dll.BluetoothFindDeviceClose.restype = wintypes.BOOL
    dll.BluetoothFindDeviceClose.argtypes = [wintypes.HANDLE]
    _WIN = {"ctypes": ctypes, "dll": dll, "SEARCH_PARAMS": SEARCH_PARAMS, "DEVICE_INFO": DEVICE_INFO}
    return _WIN


def _addr_from_ull(value):
    """BLUETOOTH_ADDRESS (little-endian 48 bits) -> 'AA:BB:CC:DD:EE:FF'."""
    return ":".join(f"{(int(value) >> (8 * i)) & 0xFF:02X}" for i in range(5, -1, -1))


def _seen_recently(st, window_s=120):
    """True if a SYSTEMTIME is within window_s of now. Windows documents it in
    neither UTC nor local time clearly, so accept either."""
    try:
        seen = datetime(st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond)
    except (ValueError, AttributeError):
        return False
    w = timedelta(seconds=window_s)
    utc_now = datetime.now(timezone.utc).replace(tzinfo=None)
    return abs(utc_now - seen) <= w or abs(datetime.now() - seen) <= w


def _win_inquiry(seconds):
    w = _win_dll()
    ctypes, dll = w["ctypes"], w["dll"]
    params = w["SEARCH_PARAMS"]()
    params.dwSize = ctypes.sizeof(params)
    params.fReturnAuthenticated = True
    params.fReturnRemembered = True
    params.fReturnUnknown = True
    params.fReturnConnected = True
    params.fIssueInquiry = True
    params.cTimeoutMultiplier = max(1, min(48, round(seconds / 1.28)))
    params.hRadio = None                         # any local radio
    info = w["DEVICE_INFO"]()
    info.dwSize = ctypes.sizeof(info)

    found = []
    handle = dll.BluetoothFindFirstDevice(ctypes.byref(params), ctypes.byref(info))
    if not handle:
        err = ctypes.get_last_error()
        if err in (0, 259):                      # ERROR_NO_MORE_ITEMS: nobody answered
            return []
        raise OSError(f"BluetoothFindFirstDevice failed (error {err}); is Bluetooth on?")
    try:
        while True:
            # Remembered (paired) devices are listed even when far away: keep
            # them only if this inquiry (or a live connection) just saw them.
            if (not info.fRemembered) or info.fConnected or _seen_recently(info.stLastSeen):
                found.append({"address": _addr_from_ull(info.Address), "name": info.szName or "",
                              "cod": int(info.ulClassofDevice), "rssi": None,
                              "connected": bool(info.fConnected),
                              "source": "Windows Bluetooth inquiry"})
            info = w["DEVICE_INFO"]()
            info.dwSize = ctypes.sizeof(info)
            if not dll.BluetoothFindNextDevice(handle, ctypes.byref(info)):
                break
    finally:
        dll.BluetoothFindDeviceClose(handle)
    return found


if __name__ == "__main__" and "--inquiry" in sys.argv:
    _child_main(sys.argv)

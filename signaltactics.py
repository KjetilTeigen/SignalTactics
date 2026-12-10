import asyncio
import time
import json
import re
import urllib.request
import csv
import io
import os
import sys
import socket
import struct
from aiohttp import web
from datetime import datetime

import platform
from bleak import BleakScanner, BleakClient
from bleak.exc import BleakError

try:
    from decoders.BT_GATT import is_safe_read, decode_gatt_characteristic, DANGER_SERVICES, gatt_name
except ImportError:
    def gatt_name(uuid):
        return ""
    DANGER_SERVICES = ["00001812"]
    def is_safe_read(uuid):
        return False    # without the decoder table, read nothing (no pairing prompts)
    def decode_gatt_characteristic(uuid, raw_bytes):
        return {"label": "HEX", "formatted": f"HEX: {raw_bytes.hex().upper()}", "promote_to_intel": False}

IS_LINUX = platform.system() == "Linux"
IS_WINDOWS = platform.system() == "Windows"


# --- Config, helpers, vendor DB, and the decoder registry are split into modules ---
from st_config import (
    HCI_COMMAND_PKT, HCI_EVENT_PKT, OGF_LE_CTL,
    OCF_LE_SET_EXT_SCAN_PARAM, OCF_LE_SET_EXT_SCAN_ENABLE, SOL_HCI, HCI_FILTER,
    __version__ as APP_VERSION,
    APP_CONFIG, HOST_LABEL, DATA_DIR, RECORDING_DIR, capture_path, events_path, TX_POWER_1M, PATH_LOSS_EXP, MAX_HISTORY,
    MFG_DICT, COMMON_UUIDS, APPEARANCE_DICT,
)
from st_vendor import load_oui, download_oui, get_vendor
from st_utils import KalmanFilter, calc_dist, parse_uuids, parse_cod
import st_classic
import st_recorder
from st_phone_state import (apply_mobile_data, apply_lock_state, track_app_uuids, update_shown_states,
                            note_app_name, is_app_name, link_nearby_hash, link_airplay_successor,
                            airplay_key, airplay_shared,
                            reset as reset_phone_state)
from st_winrt import single_packet as winrt_single_packet
from decoders.apple_continuity import APP_UUIDS, gatt_identity, airplay_identity, family_hint, FAMILY_RANK
import decoders.registry as decoder_registry
import decoders.passive as decoders_passive

# --- Shared runtime state (lives in the main process) ---
SHARED_DEVICES = {}
SYSTEM_STATUS = "Initializing Engine..."
active_scanner_tasks = []
EVENTS = []          # recent state-change / proximity events (newest last)
SESSION_START = time.time()
SESSION_SEEN = set()    # every address heard this session
SESSION_NAMED = set()   # every real advertised name heard this session
MAX_SESSION_SET = 200000
MAX_EVENTS = 150

# Decoded tags that describe what a device is DOING right now (its state),
# as opposed to what it is. Highest priority first; anything starting with
# one of STATE_PREFIXES counts, plus the explicit STATE_PHRASES.
STATE_PREFIXES = ("POWER:", "STATUS:", "MGMT:", "WI-FI:")
STATE_PHRASES = ("FINDMY OFFLINE BEACON", "WORN", "REMOVED")

GATT_TAG = "GATT: "   # prefix for tags learned by Deep Interrogate (kept across packets)
# Tags that come from somewhere other than the advertisement (Deep Interrogate,
# a linked Classic inquiry): a new BLE packet must not wipe them.
LONG_RANGE_TAG = "PHY: CODED (LONG RANGE)"   # GHOST heard it on the Coded PHY
KEEP_TAG_PREFIXES = (GATT_TAG, "BT CLASSIC", "CLASSIC CLASS:", "CLASSIC SERVICES:", "CLASSIC ADDR:", "PHY: CODED")


# Devices worth a look: an event is logged when one appears, and again if it
# comes back after being gone for WATCH_REAPPEAR_S. (tag substring, event text)
WATCHLIST = (
    ("FLIPPER ZERO", "Flipper Zero detected"),
    ("FINDMY OFFLINE BEACON", "Find My device in separated mode detected"),
    ("HAMINA CLIP", "Someone is fixing the Wi-Fi in your area (Hamina Clip)"),
)
WATCH_REAPPEAR_S = 600
WATCH_SEEN = {}     # address -> last time it was seen with a watchlist tag
APP_UUIDS_UP = {k.upper(): v for k, v in APP_UUIDS.items()}


def check_watchlist(addr, dev):
    tags = " | ".join(dev.get("intel", [])).upper()
    for needle, text in WATCHLIST:
        if needle in tags:
            now = time.time()
            last = WATCH_SEEN.get(addr)
            if last is None or now - last > WATCH_REAPPEAR_S:
                rssi = dev.get("rssi")
                where = f" ({rssi:.0f} dBm, ~{dev.get('distance', 0):.1f} m)" if isinstance(rssi, (int, float)) else ""
                log_event(addr, dev.get("name", ""), "alert", f"{text}: {dev.get('name', addr)}{where}")
            WATCH_SEEN[addr] = now
            if len(WATCH_SEEN) > 5000:
                WATCH_SEEN.clear()
            return


# MOBILE DATA: OFF and the learned PHONE: LOCKED / UNLOCKED live in
# st_phone_state (standard library only, so it can be tested on its own).

def mobile_state_of(tags):
    return next((t for t in tags if t.startswith("MOBILE DATA: ")), "")

def state_tag_of(tags):
    """Pick the single state tag from a device's decoded tags, deterministically."""
    found = [t for t in tags if t.upper().startswith(STATE_PREFIXES)
             or any(p in t.upper() for p in STATE_PHRASES)]
    found = [t for t in found if "UNKNOWN" not in t.upper()]
    return sorted(found)[0] if found else ""

def short_state(tag):
    """'POWER: STANDBY (Ready)' -> 'STANDBY (Ready)'. A Wi-Fi state keeps its
    label, so the event reads 'WI-FI: ON -> WI-FI: OFF / DISCONNECTED'."""
    if tag.upper().startswith("WI-FI:"):
        return tag
    return tag.split(":", 1)[-1].strip() if ":" in tag else tag

def log_event(mac, name, kind, text):
    ev = {"t": int(time.time() * 1000), "mac": mac, "name": name, "kind": kind, "text": text}
    EVENTS.append(ev)
    if len(EVENTS) > MAX_EVENTS:
        del EVENTS[:len(EVENTS) - MAX_EVENTS]
    # Events are rare and valuable (the state history): write each one straight to disk.
    if APP_CONFIG.get("engine_mode") != "REPLAY":
        try:
            with open(events_path(datetime.now().strftime("%Y-%m-%d")), "a", encoding="utf-8") as f:
                f.write(json.dumps({"ts": datetime.now().isoformat(), **ev}) + "\n")
        except OSError as e:
            print(f"[!] Could not write event log: {e}")


# ==========================================
# --- BLUETOOTH MULTI-ADAPTER LOOP ---
# ==========================================

def master_telemetry_callback(device, adv):
    # While a capture is being replayed, ignore the live radio entirely so
    # replayed devices are not overwritten by live packets that keep arriving
    # as the scanners wind down. Replay writes SHARED_DEVICES directly.
    if APP_CONFIG.get("engine_mode") == "REPLAY":
        return
    # Windows: Bleak merges each advert with its scan response, and the scan
    # response's manufacturer data overwrites the advert's (Apple Nearby Info
    # lost behind the overflow area). Use the packet that just arrived.
    if IS_WINDOWS:
        adv = winrt_single_packet(adv)
    # 1. Capture basic telemetry
    addr = device.address
    rec = ACTIVE_RECORDING
    if rec is not None and addr == rec.device:
        try:
            # every raw packet, untouched. Windows: the name this packet carried
            # (Bleak's device name is the latest one from advert or scan response).
            rec.add_adv(adv, name=(adv.local_name if IS_WINDOWS else getattr(device, "name", None)))
        except Exception:
            pass
    rssi = adv.rssi
    # RSSI 127 (and any non-negative) is the BLE / CoreBluetooth "unavailable"
    # sentinel, not a real reading (this is the AirTag "positive dB" bug). Reuse
    # the last good value, or skip this advertisement until we have one.
    if rssi is None or rssi >= 0:
        _prev_rssi = SHARED_DEVICES.get(addr, {}).get("rssi")
        if _prev_rssi is not None and _prev_rssi < 0:
            rssi = _prev_rssi
        else:
            return
    
    info = decoders_passive.safe_decode(device, adv, addr, SHARED_DEVICES)
    best_name = info["best_name"]; name_upper = info["name_upper"]; vendor_name = info["vendor_name"]
    detected_type = info["detected_type"]; icon = info["icon"]; intel_tags = info["intel_tags"]
    mfg_hex = info["mfg_hex"]; svc_data_hex = info["svc_data_hex"]; services_count = info["services_count"]
    addr_type = info["addr_type"]; resolved = info["resolved"]; paired = info["paired"]
    connected = info["connected"]; trusted = info["trusted"]; blocked = info["blocked"]
    svc_resolved = info["svc_resolved"]; modalias = info["modalias"]; alias = info["alias"]
    legacy_pairing = info["legacy_pairing"]; ble_class = info["ble_class"]
    uuid_names = info["uuid_names"]; appearance_str = info["appearance_str"]
    dbus_props = info["dbus_props"]

    tx_power = adv.tx_power if adv.tx_power is not None else dbus_props.get("TxPower", "N/A")

    if addr not in SHARED_DEVICES or "mac" not in SHARED_DEVICES[addr]:
        # Also repairs a partial record (anything without "mac") instead of
        # trusting it: fill in every missing field, keep what is already there.
        _partial = SHARED_DEVICES.get(addr) or {}
        SHARED_DEVICES[addr] = {
            "mac": addr, "name": "Unknown Device", "vendor": vendor_name, "first_seen": time.time(), "dtype": "", "named": False,
            "kf": KalmanFilter(), "history": [], "last_seen": time.time(),
            "velocity": 0, "mfg": mfg_hex, "tx": tx_power, "services": services_count,
            "svc_data": svc_data_hex, "addr_type": addr_type, "resolved": resolved, "icon": icon,
            "appearance": appearance_str, "paired": paired, "connected": connected, "trusted": trusted, 
            "modalias": modalias, "alias": alias, "ble_class": ble_class, "legacy": legacy_pairing,
            "blocked": blocked, "svc_resolved": svc_resolved, "uuid_names": uuid_names,
            "intel": intel_tags 
        }
        SHARED_DEVICES[addr].update(_partial)
    
    dev = SHARED_DEVICES[addr]
    old_rssi = dev.get("rssi", rssi)
    # Auto-heal missing Kalman Filters for older cached devices
    if "kf" not in dev:
        dev["kf"] = KalmanFilter()
        
    smooth_rssi = dev["kf"].update(rssi)
    dev["velocity"] = round(smooth_rssi - dev.get("rssi", rssi), 2)
    dev["rssi"] = round(smooth_rssi, 1)
    dev["distance"] = calc_dist(smooth_rssi, tx_power)
    dev["last_seen"] = time.time()
    
    # --- DYNAMIC IDENTITY CLIMBING LOGIC ---
    # A name that came with an app's UUID is the app's (Spotify sends "4"),
    # not the device's: drop it, also when it was already taken as the name.
    note_app_name(dev, 0x004C in (adv.manufacturer_data or {}), adv.service_uuids, getattr(adv, "local_name", None))
    if is_app_name(dev, best_name):
        best_name = ""
    if is_app_name(dev, dev.get("name")):
        dev["name"] = "Unknown Device"
    # Deep Interrogate read the device's own model identifier: that type and
    # name are certain and win over anything an advertisement suggests.
    if not dev.get("verified_type"):
        _family = airplay_identity(dev.get("intel", []))
        if _family:
            dev["verified_type"] = dev["verified_name"] = _family
    if dev.get("verified_type"):
        detected_type = dev["verified_type"]
        best_name = dev.get("verified_name") or best_name
    elif dev.get("family"):
        # A family from the device's own decoded states (iPhone, iPhone / iPad,
        # Mac / Apple TV); kept while a packet carries none of them.
        detected_type = dev["family"]
    current_name = dev.get("name", "Unknown Device")
    
    # ANTI-DOWNGRADE (IDENTITY LOCK)
    # Prevent generic Bluetooth spam from overwriting a verified hardware identity
    generic_labels = ["Apple Device", "Apple iOS/Mac Device", "Apple Nearby Device", "Apple AirDrop"]
    if detected_type in generic_labels:
        if any(hw in current_name for hw in ["iPhone", "iPad", "Mac", "Watch"]):
            detected_type = "" 

    if best_name and best_name != "Unknown Device":
        dev["name"] = best_name
    elif current_name == "Unknown Device" or current_name.startswith("["):
        # Ignore list prevents clutter from anti-tracking MACs
        ignore_vendors = ["Unknown / Unregistered", "Private (Hidden Vendor)", "Private (Randomized MAC)"]
        
        if vendor_name not in ignore_vendors:
            if detected_type:
                dev["name"] = f"{vendor_name} ({detected_type})"
            else:
                dev["name"] = f"[{vendor_name} Device]"
        elif detected_type:
            dev["name"] = f"[{detected_type}]"
        
    # Remember the decoded type (sticky) and whether the device advertised a real name,
    # so the UI can group reliably and tell real devices from rotating anonymous ones.
    if detected_type:
        dev["dtype"] = detected_type
    _adv_name = device.name or adv.local_name or ""
    _bare = _adv_name.replace(":", "").replace("-", "")
    if _adv_name and not (len(_bare) == 12 and all(c in "0123456789abcdefABCDEF" for c in _bare)):
        dev["named"] = True
    if len(SESSION_SEEN) < MAX_SESSION_SET:
        SESSION_SEEN.add(addr)
    if dev.get("named") and len(SESSION_NAMED) < MAX_SESSION_SET:
        SESSION_NAMED.add(dev["name"])

    dev["mfg"] = mfg_hex or dev["mfg"]
    dev["svc_data"] = svc_data_hex or dev["svc_data"]
    dev["tx"] = str(tx_power) if tx_power != "N/A" else str(dev["tx"])
    dev["services"] = int(services_count) if services_count > 0 else dev["services"]
    dev["addr_type"] = addr_type if addr_type != "N/A" else dev.get("addr_type", "N/A")
    dev["resolved"] = resolved if resolved else dev.get("resolved", False)
    dev["icon"] = icon if icon else dev.get("icon", "")
    dev["appearance"] = appearance_str if appearance_str else dev.get("appearance", "")
    dev["paired"] = paired if paired else dev.get("paired", False)
    dev["connected"] = connected if connected else dev.get("connected", False)
    dev["trusted"] = trusted if trusted else dev.get("trusted", False)
    dev["blocked"] = blocked if blocked else dev.get("blocked", False)
    dev["svc_resolved"] = svc_resolved if svc_resolved else dev.get("svc_resolved", False)
    dev["modalias"] = modalias if modalias else dev.get("modalias", "")
    dev["alias"] = alias if alias else dev.get("alias", "")
    dev["ble_class"] = ble_class if ble_class else dev.get("ble_class", "")
    dev["legacy"] = legacy_pairing if legacy_pairing else dev.get("legacy", False)
    dev["uuid_names"] = uuid_names if uuid_names else dev.get("uuid_names", "")
    if intel_tags:
        # Keep only what Deep Interrogate added (GATT reads); every other tag is
        # replaced by this packet's, so an old state never lingers next to the new one.
        saved_gatt_intel = [tag for tag in dev.get("intel", []) if tag.startswith(KEEP_TAG_PREFIXES)]
        dev["intel"] = apply_lock_state(addr, apply_mobile_data(addr, list(set(intel_tags + saved_gatt_intel))))
        _link = link_nearby_hash(addr, dev["intel"], time.time(),
                                 lambda a: (SHARED_DEVICES.get(a) or {}).get("last_seen"))
        if _link:
            dev["intel"].append(_link)
        _fam = family_hint(dev["intel"])
        if _fam and FAMILY_RANK.get(_fam, 0) > FAMILY_RANK.get(dev.get("family"), 0):
            dev["family"] = _fam
        _succ = dev.get("successor")
        if _succ and rssi > -127 and airplay_key(dev["intel"]):
            # The old address is sending again after the hand-over: two receivers.
            undo_hand_over(addr, _succ)
            airplay_shared(airplay_key(dev["intel"]))
        _prev = link_airplay_successor(addr, dev["intel"], time.time(),
                                       lambda a: (SHARED_DEVICES.get(a) or {}).get("first_seen"),
                                       lambda a: (SHARED_DEVICES.get(a) or {}).get("last_seen"))
        if _prev:
            hand_over(_prev, addr, dev, "same AirPlay address")
        if dev.get("successor_of"):
            dev["intel"].append(f"SAME AIRPLAY TARGET AS {dev['successor_of']}")
    
    dev["velocity"] = round(smooth_rssi - old_rssi, 2)
    dev["rssi"] = round(smooth_rssi, 1)
    dev["distance"] = calc_dist(smooth_rssi, tx_power)
    dev["last_seen"] = time.time()
    
    check_watchlist(addr, dev)

    # --- Behaviour decoding: emit events when a device changes state ---
    _dname = dev.get("name", "")
    _state_tag = state_tag_of(dev.get("intel", []))
    _prev_state = dev.get("_state_tag", "")
    if _state_tag:
        # A packet without a state tag keeps the last known state (no flapping).
        if _prev_state and _prev_state != _state_tag:
            log_event(addr, _dname, "state", f"{_dname}: {short_state(_prev_state)} -> {short_state(_state_tag)}")
        dev["_state_tag"] = _state_tag
    # Mobile data and the learned lock state are independent states next to Wi-Fi.
    for _prefix, _key in (("MOBILE DATA: ", "_cell_state"), ("PHONE: ", "_lock_state")):
        _now_tag = next((t for t in dev.get("intel", []) if t.startswith(_prefix)), "")
        if _now_tag:
            _prev_tag = dev.get(_key, "")
            if _prev_tag and _prev_tag != _now_tag:
                log_event(addr, _dname, "state", f"{_dname}: {_prev_tag} -> {_now_tag}")
            dev[_key] = _now_tag
    if intel_tags:
        update_shown_states(dev, dev.get("intel", []))

    # Foreground app UUID change (Apple). Keyed on Apple's company ID: an
    # iPhone uses a random address, so its OUI vendor is never "Apple". The
    # BlueZ path is skipped because its UUID list is a cumulative cache.
    if (0x004C in (adv.manufacturer_data or {}) or str(dev.get("dtype", "")).startswith("Apple")) \
            and "Adapter" not in dbus_props:
        _txt = track_app_uuids(dev, adv.service_uuids, time.time(), APP_UUIDS_UP)
        if _txt:
            log_event(addr, _dname, "appuuid", f"{_dname}: {_txt}")

    _near = dev.get("distance", 9999) <= APP_CONFIG.get("alert_threshold", 0.1)
    if _near and not dev.get("_near", False):
        log_event(addr, _dname, "proximity", f"{_dname} is very close ({dev.get('distance')} m)")
    dev["_near"] = _near

    dev["history"].append({"t": int(time.time() * 1000), "r": round(smooth_rssi, 1)})
    if len(dev["history"]) > MAX_HISTORY: dev["history"].pop(0)


async def single_adapter_scanner(adapter_name):
    while True:
        scanner = None
        try:
            if IS_LINUX:
                mode_setting = "active" if APP_CONFIG.get("active_scan", True) else "passive"
                scanner = BleakScanner(
                    detection_callback=master_telemetry_callback, 
                    adapter=adapter_name, 
                    scanning_mode=mode_setting, 
                    bluez={
                        "filters": {
                            "Transport": "auto",
                            "DuplicateData": True
                        }
                    }
                )
            else:
                # macOS CoreBluetooth / Windows: passive scanning & bluez filters are unsupported
                scanner = BleakScanner(detection_callback=master_telemetry_callback)
            
            await scanner.start()
            await asyncio.sleep(900) # Safety restart to prevent D-Bus stalls
            await scanner.stop()
            
        except asyncio.CancelledError:
            if scanner: await scanner.stop()
            break
        except Exception as e:
            if scanner: await scanner.stop()
            await asyncio.sleep(5)

async def start_scanners():
    global SYSTEM_STATUS, active_scanner_tasks
    for t in active_scanner_tasks: t.cancel()
    if active_scanner_tasks: await asyncio.gather(*active_scanner_tasks, return_exceptions=True)
    active_scanner_tasks.clear()
    
    engine = APP_CONFIG.get("engine_mode", "LIVE")
    if engine == "GHOST" and not IS_LINUX:
        engine = "LIVE"
        APP_CONFIG["engine_mode"] = "LIVE"
    SYSTEM_STATUS = f"[{engine}] Active on: {', '.join(APP_CONFIG['adapters'])}"
    
    for adapter in APP_CONFIG["adapters"]:
        if engine == "GHOST":
            t = asyncio.create_task(ghost_adapter_scanner(adapter))
        else:
            t = asyncio.create_task(single_adapter_scanner(adapter))
        active_scanner_tasks.append(t)

# ==========================================
# --- BLUETOOTH ENGINE 2: GHOST (HCI) ---
# ==========================================
class MockAdvData:
    def __init__(self, local_name, mfg, svc, uuids, tx, rssi):
        self.local_name = local_name
        self.manufacturer_data = mfg
        self.service_data = svc
        self.service_uuids = uuids
        self.tx_power = tx
        self.rssi = rssi

class MockBLEDevice:
    def __init__(self, addr, name, addr_type):
        self.address = addr
        self.name = name
        self.details = {"props": {"AddressType": addr_type, "Icon": "ghost"}} #Icon trigger

def parse_raw_ad(payload):
    idx = 0; name = ""; mfg_data = {}; svc_data = {}; uuids = []; tx_power = None
    while idx < len(payload):
        try:
            length = payload[idx]
            if length == 0: break
            if idx + 1 + length > len(payload): break
            ad_type = payload[idx+1]
            ad_data = payload[idx+2 : idx+1+length]
            
            if ad_type in (0x08, 0x09): name = ad_data.decode('utf-8', 'ignore')
            elif ad_type == 0xFF:
                if len(ad_data) >= 2:
                    comp_id = ad_data[0] | (ad_data[1] << 8)
                    mfg_data[comp_id] = ad_data[2:]
            elif ad_type == 0x16:
                if len(ad_data) >= 2:
                    uuid_str = f"0000{ad_data[0]:02x}{ad_data[1]:02x}-0000-1000-8000-00805f9b34fb"
                    svc_data[uuid_str] = ad_data[2:]
            elif ad_type in (0x02, 0x03):
                for i in range(0, len(ad_data), 2):
                    uuids.append(f"0000{ad_data[i]:02x}{ad_data[i+1]:02x}-0000-1000-8000-00805f9b34fb")
            elif ad_type == 0x0A:
                if len(ad_data) == 1: tx_power = struct.unpack("b", ad_data)[0]
        except: pass
        idx += length + 1
    return name, mfg_data, svc_data, uuids, tx_power

# --- GHOST scan setup ---
# Scan interval in units of 0.625 ms (0x60 = 60 ms). On the 1M PHY alone the
# window equals the interval: the radio listens 100% of the time (it used to
# listen 50%). With the Coded PHY (BLE "long range") added, each PHY gets half
# of every interval, so together the radio still listens all the time and
# also hears long-range devices most scanners never see.
GHOST_SCAN_INTERVAL = 0x0060
GHOST_MODES = {}   # adapter -> description of the scan mode in use


def ghost_scan_params(coded):
    """Payload of HCI LE Set Extended Scan Parameters (passive, no filtering)."""
    own_addr, filter_policy, passive = 0x00, 0x00, 0x00
    if coded:
        half = GHOST_SCAN_INTERVAL // 2
        per_phy = struct.pack("<BHH", passive, GHOST_SCAN_INTERVAL, half)
        return struct.pack("<BBB", own_addr, filter_policy, 0x05) + per_phy + per_phy   # 1M + Coded
    return (struct.pack("<BBB", own_addr, filter_policy, 0x01)
            + struct.pack("<BHH", passive, GHOST_SCAN_INTERVAL, GHOST_SCAN_INTERVAL))     # 1M, 100%


_ADDR_TYPES = {0x00: "public", 0x01: "random", 0x02: "public", 0x03: "random"}  # 2/3: identity addresses


def parse_ext_adv_reports(data, fragments):
    """HCI LE Extended Advertising Report event -> list of complete reports.

    Handles several reports per event, and advertising data split over several
    reports ("more data to come"), reassembled per (address, SID) in fragments.
    """
    out = []
    if len(data) < 5:
        return out
    count, i = data[4], 5
    for _ in range(count):
        if i + 24 > len(data):
            break
        event_type = struct.unpack_from("<H", data, i)[0]
        addr_type = data[i + 2]
        mac = ":".join(f"{b:02X}" for b in reversed(data[i + 3:i + 9]))
        primary_phy, secondary_phy, sid = data[i + 9], data[i + 10], data[i + 11]
        tx = struct.unpack_from("b", data, i + 12)[0]
        rssi = struct.unpack_from("b", data, i + 13)[0]
        dlen = data[i + 23]
        chunk = bytes(data[i + 24:i + 24 + dlen])
        i += 24 + dlen
        status = (event_type >> 5) & 0x03          # 0 complete, 1 more to come, 2 truncated
        key = (mac, sid)
        if status == 1:
            fragments[key] = fragments.get(key, b"") + chunk
            if len(fragments) > 512:
                fragments.clear()
            continue
        out.append({
            "mac": mac, "addr_type": _ADDR_TYPES.get(addr_type, "random"),
            "payload": fragments.pop(key, b"") + chunk, "rssi": rssi,
            "tx": None if tx == 127 else tx, "primary_phy": primary_phy,
            "secondary_phy": secondary_phy, "truncated": status == 2,
        })
    return out


def _ghost_deliver(mac, addr_type, payload, rssi, header_tx=None, primary_phy=1):
    name, mfg, svc, uuids, tx = parse_raw_ad(payload)
    if tx is None:
        tx = header_tx                              # extended adverts carry TX power in the header
    master_telemetry_callback(MockBLEDevice(mac, name, addr_type),
                              MockAdvData(name, mfg, svc, uuids, tx, rssi))
    if primary_phy == 0x03:                         # heard on the Coded PHY: a long-range advertiser
        d = SHARED_DEVICES.get(mac)
        if d is not None and LONG_RANGE_TAG not in d.get("intel", []):
            d.setdefault("intel", []).append(LONG_RANGE_TAG)


async def _hci_command(sock, loop, ogf, ocf, payload, timeout=1.0):
    """Send an HCI command; return its status byte, or None if no reply was seen."""
    opcode = (ogf << 10) | ocf
    try:
        sock.send(struct.pack("<BHB", HCI_COMMAND_PKT, opcode, len(payload)) + payload)
    except OSError as e:
        print(f"[!] GHOST: could not send HCI command 0x{opcode:04X}: {e}")
        return None
    deadline = loop.time() + timeout
    while True:
        left = deadline - loop.time()
        if left <= 0:
            return None
        try:
            data = await asyncio.wait_for(loop.sock_recv(sock, 1024), left)
        except (asyncio.TimeoutError, BlockingIOError):
            return None
        if len(data) >= 7 and data[0] == HCI_EVENT_PKT:
            if data[1] == 0x0E and struct.unpack_from("<H", data, 4)[0] == opcode:   # Command Complete
                return data[6]
            if data[1] == 0x0F and struct.unpack_from("<H", data, 5)[0] == opcode:   # Command Status
                return data[3]


async def ghost_adapter_scanner(adapter_name):
    global SYSTEM_STATUS
    loop = asyncio.get_running_loop()
    dev_id = int(adapter_name.replace("hci", ""))
    sock = None

    try:
        sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW, socket.BTPROTO_HCI)
        sock.bind((dev_id,))
        sock.setblocking(False)

        try:
            hci_filter = struct.pack("<I I I H", 0x10, 0xFFFFFFFF, 0xFFFFFFFF, 0x0000)
            sock.setsockopt(SOL_HCI, HCI_FILTER, hci_filter)
        except OSError as err:
            if err.errno == 22:
                hci_filter_padded = struct.pack("<I I I H H", 0x10, 0xFFFFFFFF, 0xFFFFFFFF, 0x0000, 0x0000)
                sock.setsockopt(SOL_HCI, HCI_FILTER, hci_filter_padded)
            else: raise

        # 1M + Coded first (unless SIGNALTACTICS_GHOST_CODED=0), then 1M alone.
        want_coded = os.environ.get("SIGNALTACTICS_GHOST_CODED", "1") != "0"
        mode = None
        for coded in ([True] if want_coded else []) + [False]:
            status = await _hci_command(sock, loop, OGF_LE_CTL, OCF_LE_SET_EXT_SCAN_PARAM, ghost_scan_params(coded))
            if status in (0x00, None):
                mode = "1M + Coded PHY (long range)" if coded else "1M PHY, listening 100%"
                break
            print(f"[i] GHOST {adapter_name}: adapter refused "
                  f"{'Coded PHY' if coded else '1M'} scanning (HCI status 0x{status:02X})"
                  + ("; falling back to 1M only" if coded else ""))
        if mode is None:
            mode = "1M PHY (adapter refused the scan parameters)"
        status = await _hci_command(sock, loop, OGF_LE_CTL, OCF_LE_SET_EXT_SCAN_ENABLE,
                                    struct.pack("<B B H H", 0x01, 0x00, 0x0000, 0x0000))
        if status not in (0x00, None):
            print(f"[!] GHOST {adapter_name}: scan enable refused (HCI status 0x{status:02X}). "
                  f"Is another scan running? Try RESTART BLUEZ.")
        GHOST_MODES[adapter_name] = mode
        print(f"[i] GHOST {adapter_name}: {mode}")
        if APP_CONFIG.get("engine_mode") == "GHOST":
            SYSTEM_STATUS = f"[GHOST] Active on: {', '.join(APP_CONFIG['adapters'])} ({mode})"

        fragments = {}
        while True:
            try:
                # An HCI event can be up to 258 bytes: never read less than that.
                data = await loop.sock_recv(sock, 1024)
                if not data or len(data) < 4 or data[0] != HCI_EVENT_PKT or data[1] != 0x3E:
                    continue
                subevent = data[3]
                if subevent == 0x0D:                    # LE Extended Advertising Report
                    for rep in parse_ext_adv_reports(data, fragments):
                        _ghost_deliver(rep["mac"], rep["addr_type"], rep["payload"], rep["rssi"],
                                       rep["tx"], rep["primary_phy"])
                elif subevent == 0x02 and len(data) >= 15:   # legacy LE Advertising Report
                    addr_type_flag = data[6]
                    mac = ":".join(f"{b:02X}" for b in reversed(data[7:13]))
                    payload = data[14:14 + data[13]]
                    rssi = struct.unpack("b", bytes([data[-1]]))[0]
                    _ghost_deliver(mac, _ADDR_TYPES.get(addr_type_flag, "random"), payload, rssi)
            except asyncio.CancelledError:
                break
            except BlockingIOError:
                await asyncio.sleep(0.01)

    except Exception as e:
        print(f"GHOST MODE FAILED: {e}")
    finally:
        if sock is not None:
            try:
                opcode = (OGF_LE_CTL << 10) | OCF_LE_SET_EXT_SCAN_ENABLE
                disable = struct.pack("<B B H H", 0x00, 0x00, 0x0000, 0x0000)
                sock.send(struct.pack("<BHB", HCI_COMMAND_PKT, opcode, len(disable)) + disable)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass

# ==========================================
# --- BURST LOGIC - GET DEVICE NAMES ---
# ==========================================

# --- BURST LOGIC ---
is_bursting = False

# ==========================================
# --- BLUETOOTH CLASSIC (macOS / Windows) ---
# ==========================================
# On Linux, BlueZ interleaves a Classic inquiry with BLE scanning in LIVE mode
# and those devices arrive through master_telemetry_callback. Bleak is BLE-only
# on macOS and Windows, so there st_classic runs the inquiry during ACTIVE BURST.

NO_RSSI_TAG = "NO RSSI (Windows inquiry)"
CLASSIC_LINKS = {}   # Classic address -> key of the BLE device it was merged into


def _classic_tags_for(dev, addr, cod, rssi, linked):
    """Replace a device's Classic tags with fresh ones for this inquiry result."""
    old = [t for t in dev.get("intel", [])
           if t != "BT CLASSIC" and not t.startswith(("CLASSIC CLASS:", "CLASSIC SERVICES:", "CLASSIC ADDR:"))
           and t != NO_RSSI_TAG]
    tags = st_classic.classic_tags(cod)
    if linked:
        tags.append(f"CLASSIC ADDR: {addr}")
    elif rssi is None:
        tags.append(NO_RSSI_TAG)
    dev["intel"] = old + tags


def find_ble_twin(addr, name):
    """The BLE entry of the same physical device, or (None, "").

    1. a BLE device that advertises this Classic address (e.g. a Samsung SEC-MAC)
    2. otherwise exactly one BLE device advertising the very same real name
       (macOS hides BLE addresses behind per-host UUIDs, so the name is often
       the only thing both radios share). Two devices with that name: no link.
    """
    want = f"SEC-MAC: {addr}"
    for key, d in SHARED_DEVICES.items():
        if key != addr and not d.get("classic_only") and want in d.get("intel", []):
            return key, "it advertises this Classic address"
    n = name.strip().lower()
    if len(n) >= 4:
        hits = [k for k, d in SHARED_DEVICES.items()
                if k != addr and not d.get("classic_only") and d.get("named")
                and str(d.get("name", "")).strip().lower() == n]
        if len(hits) == 1:
            return hits[0], "same advertised name"
    return None, ""


def ingest_classic(rec):
    """Add or update a device found by a Classic inquiry."""
    addr = st_classic.normalise_address(rec.get("address", ""))
    if len(addr) != 17:
        return
    now = time.time()
    cod = int(rec.get("cod") or 0)
    label, icon, _services = st_classic.classic_type(cod)
    dtype = f"Classic {label}" if label else "Bluetooth Classic"
    name = str(rec.get("name") or "").strip()
    rssi = rec.get("rssi")

    # Same physical device already known over BLE? Merge instead of a second entry.
    twin = CLASSIC_LINKS.get(addr)
    why = "linked earlier"
    if twin not in SHARED_DEVICES:
        twin, why = find_ble_twin(addr, name)
    if twin:
        d = SHARED_DEVICES[twin]
        first_link = CLASSIC_LINKS.get(addr) != twin
        CLASSIC_LINKS[addr] = twin
        standalone = SHARED_DEVICES.get(addr)
        if standalone is not None and standalone.get("classic_only"):
            del SHARED_DEVICES[addr]          # an earlier burst's separate entry
        _classic_tags_for(d, addr, cod, rssi, linked=True)
        if cod and not d.get("ble_class"):
            d["ble_class"] = parse_cod(cod)
        d["last_seen"] = now
        if first_link:
            log_event(twin, d.get("name", ""), "classic",
                      f"{d.get('name', '')}: Classic {addr} is the same device ({why})")
        return

    dev = SHARED_DEVICES.get(addr)
    if not dev or "mac" not in dev:
        dev = {
            "mac": addr, "name": name or f"[{dtype}]", "vendor": get_vendor(addr, "public"),
            "first_seen": now, "dtype": dtype, "named": False, "kf": KalmanFilter(),
            "history": [], "last_seen": now, "velocity": 0, "mfg": "", "tx": "N/A",
            "services": 0, "svc_data": "", "addr_type": "public (Classic)", "resolved": False,
            "icon": icon, "appearance": "", "paired": False, "connected": False,
            "trusted": False, "modalias": "", "alias": "", "ble_class": "", "legacy": False,
            "blocked": False, "svc_resolved": False, "uuid_names": "", "intel": [],
            "rssi": -100.0, "distance": calc_dist(-100, "N/A"), "classic_only": True,
        }
        SHARED_DEVICES[addr] = dev

    if name:
        dev["name"] = name
        dev["named"] = True
    dev["dtype"] = dev.get("dtype") or dtype          # a dual-mode device keeps its BLE type
    dev["icon"] = dev.get("icon") or icon
    if cod:
        dev["ble_class"] = dev.get("ble_class") or parse_cod(cod)
    dev["connected"] = bool(dev.get("connected") or rec.get("connected"))
    _classic_tags_for(dev, addr, cod, rssi, linked=False)

    if rssi is not None:
        if "kf" not in dev:
            dev["kf"] = KalmanFilter()
        smooth = dev["kf"].update(rssi)
        dev["velocity"] = round(smooth - dev.get("rssi", smooth), 2)
        dev["rssi"] = round(smooth, 1)
        dev["distance"] = calc_dist(smooth, "N/A")
        dev.setdefault("history", []).append({"t": int(now * 1000), "r": round(smooth, 1)})
        if len(dev["history"]) > MAX_HISTORY:
            dev["history"].pop(0)
    dev["last_seen"] = now
    if len(SESSION_SEEN) < MAX_SESSION_SET:
        SESSION_SEEN.add(addr)
    if dev.get("named") and len(SESSION_NAMED) < MAX_SESSION_SET:
        SESSION_NAMED.add(dev["name"])


async def run_classic_burst(seconds=10):
    """One Classic inquiry on macOS / Windows; results land in the device table."""
    if IS_LINUX:
        return                                   # BlueZ does it in LIVE mode
    ok, how = st_classic.available()
    if not ok:
        print(f"[i] {how}")
        log_event("", "", "classic", how)
        return
    try:
        recs = await st_classic.inquiry(seconds) or []
    except Exception as e:
        msg = f"Classic inquiry failed: {e}"
        print(f"[!] {msg}")
        log_event("", "", "classic", msg)
        return
    for rec in recs:
        try:
            ingest_classic(rec)
        except Exception as e:
            print(f"[!] Skipped a Classic result: {e!r}")
    log_event("", "", "classic", f"Classic inquiry ({how}): {len(recs)} device(s) answered")


async def run_active_burst():
    global is_bursting, SYSTEM_STATUS
    is_bursting = True
    
    # 1. Save the current state so we know what to revert to
    previous_engine = APP_CONFIG.get("engine_mode", "GHOST")
    previous_active = APP_CONFIG.get("active_scan", False)
    
    # 2. Force the Engine into LIVE (Active) Mode
    APP_CONFIG["engine_mode"] = "LIVE"
    APP_CONFIG["active_scan"] = True
    SYSTEM_STATUS = "ACTIVE BURST: 15s BLE + CLASSIC INQUIRY (TRANSMITTING)"
    await start_scanners()
    # macOS / Windows: run the Classic inquiry alongside the BLE scan. It may
    # finish a little after the burst (name lookups); that is fine.
    asyncio.create_task(run_classic_burst(10))
    
    # 3. Keep the scanner hot for 15 seconds
    await asyncio.sleep(15)
    
    # 4. Revert to the previous passive state
    APP_CONFIG["engine_mode"] = previous_engine
    APP_CONFIG["active_scan"] = previous_active
    SYSTEM_STATUS = f"Burst complete. Returned to {previous_engine}."
    await start_scanners()
    
    is_bursting = False

async def handle_active_burst(request):
    global is_bursting
    if is_bursting:
        return web.json_response({"status": "ignored", "msg": "Burst already running"})
    
    # Fire and forget the task so the UI button responds instantly
    asyncio.create_task(run_active_burst())
    return web.json_response({"status": "success"})

# ==========================================
# --- DEEP INTERROGATION ENGINE ---
# ==========================================
async def _interrogate_logic(mac):
    """Connect, map the whole GATT tree, but READ only standard public
    characteristics (decoders/BT_GATT.py SAFE_READ_UUIDS). Reading a protected
    vendor characteristic makes the OS start pairing on its own, so those are
    listed, not read. ble_interrogator.py is the read-everything tool for your
    own devices."""
    try:
        async with BleakClient(mac, timeout=10.0) as client:
            if not client.is_connected:
                SHARED_DEVICES[mac]["gatt_data"] = ["Connection Failed / Target rejected."]
                return

            gatt_log = ["CONNECTED. Mapping GATT (standard characteristics read, vendor ones listed only)"]
            n_read = n_skipped = 0
            gatt_values = {}
            for service in client.services:
                short_svc = service.uuid.split('-')[0].zfill(8).lower()
                if short_svc in DANGER_SERVICES:
                    gatt_log.append(f"[{short_svc}] skipped (HID service)")
                    continue
                desc = gatt_name(service.uuid) or service.description or "service"
                if desc.lower() in ("unknown", "vendor specific", "service"):
                    member = COMMON_UUIDS.get(short_svc[4:].upper()) if short_svc.startswith("0000") else None
                    desc = f"{member} (member UUID)" if member else desc
                gatt_log.append(f"[{short_svc}] {desc}")
                for char in service.characteristics:
                    short_chr = char.uuid.split('-')[0].zfill(8).lower()
                    props = ",".join(char.properties)
                    known = gatt_name(char.uuid)
                    label = f"{short_chr} {known} ({props})" if known else f"{short_chr} ({props})"
                    if "read" not in char.properties:
                        gatt_log.append(f"  {label}")
                        continue
                    if not is_safe_read(char.uuid):
                        n_skipped += 1
                        why = ("standard characteristic not on the safe-read list"
                               if char.uuid.lower().endswith("-0000-1000-8000-00805f9b34fb")
                               else "vendor characteristic")
                        gatt_log.append(f"  {label} not read: {why}, reading could ask to pair")
                        continue
                    try:
                        await asyncio.sleep(0.05)
                        payload = await client.read_gatt_char(char.uuid)
                        res = decode_gatt_characteristic(char.uuid, bytes(payload))
                        decoded = res["formatted"]
                        gatt_values[res["label"]] = decoded.split(":", 1)[-1].strip()
                        gatt_log.append(f"  {decoded}")
                        n_read += 1
                        promote = res["promote_to_intel"]
                        if res["label"] == "Device Name":
                            # The GAP name often carries the serial ("Clip-00028")
                            # while the advertisement uses a product name: keep it.
                            gap = decoded.split(":", 1)[-1].strip()
                            promote = bool(gap) and gap != (SHARED_DEVICES[mac].get("name") or "")
                        if promote:
                            badge = f"{GATT_TAG}{decoded}"
                            if badge not in SHARED_DEVICES[mac]["intel"]:
                                SHARED_DEVICES[mac]["intel"].append(badge)
                    except Exception as e:
                        gatt_log.append(f"  {short_chr} read failed: {e}")
            ident = gatt_identity(gatt_values)
            if ident:
                dev = SHARED_DEVICES[mac]
                dev["verified_type"], dev["verified_name"] = ident
                dev["dtype"], dev["name"] = ident
                gatt_log.append(f"IDENTIFIED: {ident[0]} (from its Model Number)")
            gatt_log.append(f"DONE. Read {n_read} standard characteristic(s); left {n_skipped} vendor "
                            f"characteristic(s) unread to avoid pairing prompts.")
            SHARED_DEVICES[mac]["gatt_data"] = gatt_log

    except BleakError as e:
        SHARED_DEVICES[mac]["gatt_data"] = [f"BLE Stack Rejected: {str(e)}"]

async def run_interrogation(mac):
    global SHARED_DEVICES
    if mac not in SHARED_DEVICES: return

    SHARED_DEVICES[mac]["gatt_data"] = ["Interrogation Initialized..."]

    try:
        await asyncio.wait_for(_interrogate_logic(mac), timeout=15.0)
    except asyncio.TimeoutError:
        SHARED_DEVICES[mac]["gatt_data"] = ["TIMEOUT: Radio locked or target vanished."]
    except Exception as e:
        SHARED_DEVICES[mac]["gatt_data"] = [f"Error: {str(e)}"]

# ==========================================
# --- STATE RECORDER (web UI front end of st_recorder) ---
# ==========================================
ACTIVE_RECORDING = None
_RECORDING_FILE = re.compile(r"^recording_[A-Za-z0-9_-]+\.jsonl$")


async def handle_record_start(request):
    global ACTIVE_RECORDING
    data = await request.json()
    mac = data.get("mac")
    if not mac:
        return web.json_response({"ok": False, "msg": "no device"}, status=400)
    if ACTIVE_RECORDING is not None:
        return web.json_response({"ok": False, "msg": "a recording is already running"}, status=409)
    name = SHARED_DEVICES.get(mac, {}).get("name", "")
    ACTIVE_RECORDING = st_recorder.Recording(mac, name=name, tool="SignalTactics web UI",
                                             settle=float(data.get("settle", 1.0)),
                                             labels=data.get("labels") or [])
    return web.json_response({"ok": True, "recording": ACTIVE_RECORDING.status()})


async def handle_record_mark(request):
    data = await request.json()
    rec = ACTIVE_RECORDING
    if rec is None:
        return web.json_response({"ok": False, "msg": "not recording"}, status=409)
    label = rec.mark(str(data.get("label", ""))[:40])
    return web.json_response({"ok": bool(label), "recording": rec.status()})


async def handle_record_stop(request):
    global ACTIVE_RECORDING
    rec, ACTIVE_RECORDING = ACTIVE_RECORDING, None
    if rec is None:
        return web.json_response({"ok": False, "msg": "not recording"}, status=409)
    if not rec.packets:
        return web.json_response({"ok": False, "msg": "No packets were recorded from this device."})
    path = rec.save(RECORDING_DIR)
    report = st_recorder.format_report(st_recorder.analyze(rec, MFG_DICT))
    log_event(rec.device, rec.name, "record",
              f"Recording saved: {rec.name or rec.device}, {len(rec.packets)} packets, {len(rec.marks)} labels")
    return web.json_response({"ok": True, "file": os.path.basename(path), "report": report,
                              "packets": len(rec.packets)})


async def handle_record_file(request):
    name = request.query.get("name", "")
    path = os.path.join(RECORDING_DIR, name)
    if not _RECORDING_FILE.match(name) or not os.path.isfile(path):
        return web.json_response({"ok": False, "msg": "no such recording"}, status=404)
    return web.FileResponse(path, headers={"Content-Disposition": f'attachment; filename="{name}"'})


async def handle_interrogate(request):
    data = await request.json()
    mac = data.get("mac")
    if mac:
        asyncio.create_task(run_interrogation(mac))
        return web.json_response({"status": "success"})
    return web.json_response({"status": "error"}, status=400)


# ==========================================
# --- WEB SERVER & UI ---
# ==========================================

async def handle_index(request):
    page = HTML_PAYLOAD.replace("__HOST_LABEL__", HOST_LABEL).replace("__APP_VERSION__", APP_VERSION)
    return web.Response(text=page, content_type='text/html', headers={'Cache-Control': 'no-store'})

async def handle_config_post(request):
    global SYSTEM_STATUS, SHARED_DEVICES
    try:
        data = await request.json()
        restart_needed = False
        
        if 'threshold' in data: APP_CONFIG['alert_threshold'] = float(data['threshold'])

        if 'engine' in data:
            new_engine = data['engine']
            # ENFORCEMENT: LIVE always needs Active Scan for names, GHOST is bare-metal passive
            target_active_scan = (new_engine == "LIVE")
            
            # Check if we need to flip the mode OR change the engine
            if new_engine != APP_CONFIG.get('engine_mode') or target_active_scan != APP_CONFIG.get('active_scan'):
                APP_CONFIG['engine_mode'] = new_engine
                APP_CONFIG['active_scan'] = target_active_scan
                restart_needed = True

        if 'adapters' in data:
            new_adapters = [a.strip() for a in data['adapters'].split(',') if a.strip()]
            if new_adapters != APP_CONFIG['adapters']:
                APP_CONFIG['adapters'] = new_adapters
                restart_needed = True
                
        # Restarting live scanners means leaving any replay.
        if restart_needed and REPLAY is not None:
            await _end_replay(restart=False)

        if restart_needed:
            SYSTEM_STATUS = f"Restarting array as [{APP_CONFIG['engine_mode']}]..."
            asyncio.create_task(start_scanners())
            
        return web.json_response({"status": "success", "config": APP_CONFIG})
    except Exception as e:
        return web.json_response({"status": "error", "msg": str(e)}, status=400)

async def handle_data(request):
    current_time = time.time()
    replaying = APP_CONFIG.get("engine_mode") == "REPLAY"
    lock = (request.query.get("lock") or "").upper()
    try:
        since = int(request.query.get("since", "0"))
    except ValueError:
        since = 0
    # While replaying, send only records changed since the client's last version.
    delta = replaying and since > 0
    active = {}

    # 5-Minute Purge Timer (300 seconds). A replay is a fixed record of the
    # past, so it is never purged for age.
    PURGE_THRESHOLD = 300

    for mac, dev in list(SHARED_DEVICES.items()):
        if not replaying and (current_time - dev.get("last_seen", 0)) > PURGE_THRESHOLD:
            del SHARED_DEVICES[mac]
            continue
        is_lock = mac.upper() == lock
        if delta and not is_lock and dev.get("_v", 0) <= since:
            continue
        try:
            p = device_payload(mac, dev)
            # Only the locked target's RSSI trend and GATT map are drawn, so the
            # bulk feed leaves them out (they dominate the payload size).
            if not is_lock:
                p["history"] = []
                p["gatt_data"] = []
            active[mac] = p
        except Exception as exc:
            # One malformed record (e.g. from an old export) must never take
            # down the whole feed. Report it once and leave it out.
            if mac not in _BAD_RECORDS:
                _BAD_RECORDS.add(mac)
                print(f"[!] Skipping malformed device record {mac}: {exc!r}")

    resp = _data_response(active)
    resp["delta"] = delta
    resp["version"] = DATA_VERSION
    resp["session"] = REPLAY_SESSION
    resp["replay"] = _replay_status()
    return web.json_response(resp)


_BAD_RECORDS = set()


def hand_over(old_addr, new_addr, dev, why):
    """A device moved to a new address: carry its identity over, point the old
    entry at the new one (the UI's locked target follows it), and keep a
    running recording on the device."""
    global ACTIVE_RECORDING
    old = SHARED_DEVICES.get(old_addr) or {}
    dev["successor_of"] = old_addr
    old["successor"] = new_addr
    for key in ("verified_type", "verified_name", "family"):
        if old.get(key) and not dev.get(key):
            dev[key] = old[key]
    if dev.get("verified_type"):
        dev["dtype"], dev["name"] = dev["verified_type"], dev.get("verified_name") or dev["verified_type"]
    elif dev.get("family"):
        dev["dtype"] = dev["family"]
    if not dev.get("_state_tag") and old.get("_state_tag"):
        dev["_state_tag"] = old["_state_tag"]
    rec = ACTIVE_RECORDING
    if rec is not None and rec.device == old_addr:
        rec.device = new_addr
    log_event(new_addr, dev.get("name", ""), "addr",
              f"{dev.get('name', '')}: new address {new_addr} (was {old_addr}, {why})")


def undo_hand_over(old_addr, new_addr):
    old = SHARED_DEVICES.get(old_addr) or {}
    new = SHARED_DEVICES.get(new_addr) or {}
    old.pop("successor", None)
    if new.get("successor_of") == old_addr:
        new.pop("successor_of", None)
        if new.get("verified_type") and new.get("verified_type") == old.get("verified_type"):
            new.pop("verified_type", None); new.pop("verified_name", None)
            new["name"], new["dtype"] = "Unknown Device", ""
    log_event(old_addr, old.get("name", ""), "addr",
              f"{old.get('name', '')}: still sending, so {new_addr} is another device")


def device_payload(mac, dev):
    """One device as the UI expects it. Missing fields get safe defaults."""
    g = dev.get
    last_seen = g("last_seen", time.time())
    return {
        "mac": g("mac", mac), "name": g("name", "Unknown Device"), "vendor": g("vendor", "Unknown"),
        "rssi": g("rssi", -100), "distance": g("distance", 0), "history": g("history", []),
        "velocity": g("velocity", 0), "lastSeen": last_seen, "mfg": g("mfg", ""),
        "firstSeen": g("first_seen", last_seen), "dtype": g("dtype", ""), "named": g("named", False),
        "state": g("_state_tag", ""), "tx": g("tx", "N/A"), "services": g("services", 0),
        "svc_data": g("svc_data", ""), "addr_type": g("addr_type", "N/A"), "resolved": g("resolved", False),
        "icon": g("icon", ""), "appearance": g("appearance", ""), "paired": g("paired", False),
        "connected": g("connected", False), "trusted": g("trusted", False), "modalias": g("modalias", ""),
        "alias": g("alias", ""), "ble_class": g("ble_class", ""), "legacy": g("legacy", False),
        "blocked": g("blocked", False), "svc_resolved": g("svc_resolved", False),
        "uuid_names": g("uuid_names", ""), "intel": g("intel", []), "gatt_data": g("gatt_data", []),
        "capSeen": g("_cap_t"),   # replay only: when the capture last heard the device
        "appSwitch": g("_app_switch_at"),   # epoch s of the last foreground app UUID change
        "appSwitches": g("_app_switches", 0),   # count of foreground app UUID changes this session
        # Last lock / mobile-data reading (st_phone_state.update_shown_states).
        "sticky": [v for v in (g("_shown") or {}).values() if v],
        "successor": g("successor"),         # newer address of the same device
        "successorOf": g("successor_of"),    # older address of the same device
    }


def _data_response(active):
    return {
        "status": SYSTEM_STATUS,
        "devices": active,
        "serverTime": time.time(),
        "events": EVENTS[-60:],
        "stats": {"seen_total": len(SESSION_SEEN), "named_total": len(SESSION_NAMED), "since": SESSION_START},
        "recording": ACTIVE_RECORDING.status() if ACTIVE_RECORDING is not None else None,
        "config": {
            "alertThreshold": APP_CONFIG["alert_threshold"],
            "adapters": ", ".join(APP_CONFIG["adapters"]),
            "engine": APP_CONFIG.get("engine_mode", "LIVE"),
            "activeScan": APP_CONFIG.get("active_scan", False)
        }
    }

async def handle_restart_bt(request):
    global SYSTEM_STATUS, active_scanner_tasks
    SYSTEM_STATUS = "RESTARTING BLUEZ SERVICE..."
    
    # 1. Gracefully kill active scanners
    for t in active_scanner_tasks: t.cancel()
    active_scanner_tasks.clear()
    
    # 2. Execute the system level restart
    os.system("systemctl restart bluetooth")
    await asyncio.sleep(4) # Give Linux time to bring the daemon back up
    
    # 3. Spin the scanners back up
    asyncio.create_task(start_scanners())
    
    return web.json_response({"status": "success"})

async def persistence_logger():
    """
    Saves snapshots to a new JSONL file every 24 hours.
    Mirroring the 'handle_export' depth exactly.
    """
    PRUNE_THRESHOLD = 86400 # 24 Hours
    current_log_date = datetime.now().strftime("%Y-%m-%d")
    logged_trackers = {} # MAC -> last_seen_timestamp

    while True:
        await asyncio.sleep(60)
        # Replayed records carry fresh timestamps but are not new observations:
        # never write them back into the capture log.
        if APP_CONFIG.get("engine_mode") == "REPLAY":
            continue
        now_dt = datetime.now()
        now_date_str = now_dt.strftime("%Y-%m-%d")
        now_ts = time.time()

        if now_date_str != current_log_date:
            current_log_date = now_date_str
            logged_trackers.clear() 

        log_filename = capture_path(current_log_date)

        try:
            with open(log_filename, "a", encoding="utf-8") as f:
                for mac, dev in list(SHARED_DEVICES.items()):
                    last_seen = dev.get("last_seen", 0)
                    
                    # Only log if there is NEW data for this MAC
                    if mac in logged_trackers and last_seen <= logged_trackers[mac]:
                        if (now_ts - last_seen) > PRUNE_THRESHOLD:
                            del SHARED_DEVICES[mac]
                            if mac in logged_trackers: del logged_trackers[mac]
                        continue 

                    # FULL DEPTH SAVE (Matches handle_export exactly)
                    entry = {
                        "ts": now_dt.isoformat(),
                        "uptime": time.monotonic(), # Critical for fixing WLANPi clock
                        "mac": str(dev.get("mac", "")),
                        "name": str(dev.get("name", "")),
                        "vendor": str(dev.get("vendor", "")),
                        "rssi": float(dev.get("rssi", 0)),
                        "distance": float(dev.get("distance", 0)),
                        "velocity": float(dev.get("velocity", 0)),
                        "last_seen": float(last_seen),
                        "mfg": str(dev.get("mfg", "")),
                        "tx": str(dev.get("tx", "")),
                        "services": int(dev.get("services", 0)),
                        "svc_data": str(dev.get("svc_data", "")),
                        "addr_type": str(dev.get("addr_type", "")),
                        "resolved": bool(dev.get("resolved", False)),
                        "icon": str(dev.get("icon", "")),
                        "appearance": str(dev.get("appearance", "")),
                        "paired": bool(dev.get("paired", False)),
                        "connected": bool(dev.get("connected", False)),
                        "trusted": bool(dev.get("trusted", False)),
                        "modalias": str(dev.get("modalias", "")),
                        "alias": str(dev.get("alias", "")),
                        "ble_class": str(dev.get("ble_class", "")),
                        "legacy": bool(dev.get("legacy", False)),
                        "blocked": bool(dev.get("blocked", False)),
                        "svc_resolved": bool(dev.get("svc_resolved", False)),
                        "uuid_names": str(dev.get("uuid_names", "")),
                        "history": list(dev.get("history") or []),
                        "gatt_data": list(dev.get("gatt_data") or []),
                        # Decoded identity and behaviour (what makes a capture worth keeping)
                        "first_seen": float(dev.get("first_seen", last_seen)),
                        "dtype": str(dev.get("dtype", "")),
                        "named": bool(dev.get("named", False)),
                        "state": str(dev.get("_state_tag", "")),
                        "intel": list(dev.get("intel") or [])
                    }
                    f.write(json.dumps(entry) + "\n")
                    logged_trackers[mac] = last_seen 
            
        except Exception as e:
            # Never let a write problem (disk full, permissions) stop the logger:
            # report it and try again on the next round.
            print(f"[!] Capture log write failed ({log_filename}): {e}")

async def handle_log_stats(request):
    """Endpoint to check the current log file status."""
    current_log = capture_path(datetime.now().strftime('%Y-%m-%d'))
    if os.path.exists(current_log):
        size = os.path.getsize(current_log)
        # Get last 5 lines for a quick preview
        with open(current_log, "r") as f:
            lines = f.readlines()
            preview = lines[-5:] if lines else []
        return web.json_response({
            "filename": current_log, 
            "size_kb": round(size/1024, 2),
            "total_entries": len(lines),
            "recent": preview
        })
    return web.json_response({"error": "No log file found for today."}, status=404)


async def handle_export(request):
    # DEEP SANITIZATION: Fixes the 500 JSON Error caused by D-Bus objects
    try:
        safe_payload = {}
        for mac, dev in list(SHARED_DEVICES.items()):
            safe_payload[mac] = {
                "mac": str(dev.get("mac", "")),
                "name": str(dev.get("name", "")),
                "vendor": str(dev.get("vendor", "")),
                "rssi": float(dev.get("rssi", 0)),
                "distance": float(dev.get("distance", 0)),
                "velocity": float(dev.get("velocity", 0)),
                "last_seen": float(dev.get("last_seen", 0)),
                "mfg": str(dev.get("mfg", "")),
                "tx": str(dev.get("tx", "")),
                "services": int(dev.get("services", 0)),
                "svc_data": str(dev.get("svc_data", "")),
                "addr_type": str(dev.get("addr_type", "")),
                "resolved": bool(dev.get("resolved", False)),
                "icon": str(dev.get("icon", "")),
                "appearance": str(dev.get("appearance", "")),
                "paired": bool(dev.get("paired", False)),
                "connected": bool(dev.get("connected", False)),
                "trusted": bool(dev.get("trusted", False)),
                "modalias": str(dev.get("modalias", "")),
                "alias": str(dev.get("alias", "")),
                "ble_class": str(dev.get("ble_class", "")),
                "legacy": bool(dev.get("legacy", False)),
                "blocked": bool(dev.get("blocked", False)),
                "svc_resolved": bool(dev.get("svc_resolved", False)),
                "uuid_names": str(dev.get("uuid_names", "")),
                "first_seen": float(dev.get("first_seen", dev.get("last_seen", 0))),
                "dtype": str(dev.get("dtype", "")),
                "named": bool(dev.get("named", False)),
                "state": str(dev.get("_state_tag", "")),
                "intel": list(dev.get("intel") or []),
                "history": dev.get("history", []),
                "gatt_data": dev.get("gatt_data", [])
            }
        return web.json_response(safe_payload)
    except Exception as e:
        return web.json_response({"error": str(e)}, status=500)

# ==========================================
# --- REPLAY PLAYER ---
# ==========================================
# A loaded capture is played back by a controllable player (play/pause, seek,
# speed, exit). Each replayed record is re-run through the current community
# and private decoders, so decoders added after the capture was recorded still
# apply. While replaying, live radio is ignored (master_telemetry_callback)
# and the 5-minute purge is suspended (handle_data).
replay_task = None
REPLAY = None          # player state while a capture is loaded, else None
DATA_VERSION = 0       # bumped on every replayed write; drives delta updates
REPLAY_SESSION = 0     # bumped on every import, seek or exit; the UI resets its cache

_ANON_VENDOR_WORDS = ("unknown", "unregistered", "private", "randomi")


def _bump_version():
    global DATA_VERSION
    DATA_VERSION += 1
    return DATA_VERSION


def _redecode_record(rec):
    """Re-run the community and private decoders on one replayed record.

    Seeded with the labels stored at capture time (the built-in decoder's
    output), mirroring the live order: built-in first, registry fills gaps.
    """
    name = rec.get("name") or ""
    advertised = "" if name.startswith("[") else name
    ctx = {
        "addr": rec.get("mac"), "name": advertised, "vendor": rec.get("vendor", ""),
        "mfg_hex": rec.get("mfg") or "", "svc_data_hex": rec.get("svc_data") or "",
        "uuid_names": rec.get("uuid_names") or "", "service_count": rec.get("services", 0),
        "ble_class": rec.get("ble_class") or "", "icon": rec.get("icon") or "",
        "detected_type": rec.get("dtype") or "", "intel": list(rec.get("intel") or []),
    }
    try:
        decoder_registry.run_passive(ctx)
    except Exception:
        return
    new_type = ctx.get("detected_type") or ""
    if new_type and new_type != (rec.get("dtype") or ""):
        rec["dtype"] = new_type
        if not name or name.startswith("["):
            rec["name"] = f"[{new_type}]"
    rec["icon"] = ctx.get("icon") or rec.get("icon", "")
    rec["ble_class"] = ctx.get("ble_class") or rec.get("ble_class", "")
    seen = set()
    rec["intel"] = apply_lock_state(rec.get("mac"), apply_mobile_data(
        rec.get("mac"), [t for t in ctx.get("intel", []) if not (t in seen or seen.add(t))]),
        rec.get("_cap_t"))
    # Name the vendor from the Bluetooth company ID when the address gave none.
    vendor = (rec.get("vendor") or "").lower()
    if not vendor or any(w in vendor for w in _ANON_VENDOR_WORDS):
        cid = (rec.get("mfg") or "")[:4].upper()
        if cid in MFG_DICT:
            rec["vendor"] = MFG_DICT[cid]


def _apply_replay_entry(src):
    """Insert one capture record into the device table as a fresh copy.

    The source record stays untouched so a seek can replay it again.
    Timestamps are shifted to now so ages in the UI read naturally.
    """
    rec = dict(src)
    now = time.time()
    shift = now - src["_cap_t"]
    rec["last_seen"] = now
    rec["history"] = [
        {**h, "t": h["t"] + shift * 1000}
        for h in (src.get("history") or []) if isinstance(h, dict) and "t" in h
    ]
    rec["intel"] = list(src.get("intel") or [])
    rec.setdefault("_state_tag", src.get("state", ""))
    _redecode_record(rec)
    rec["_v"] = _bump_version()
    SHARED_DEVICES[rec["mac"]] = rec


def _playhead(r):
    """Current playback position (capture time), interpolated while playing."""
    if r["paused"] or r["done"] or r["speed"] <= 0:
        return r["pos"]
    p = r["anchor_cap"] + (time.time() - r["anchor_wall"]) * r["speed"]
    return min(max(p, r["pos"]), r["end"])


def _replay_reanchor(r):
    r["anchor_wall"] = time.time()
    r["anchor_cap"] = r["pos"]


def _replay_status():
    r = REPLAY
    if r is None:
        return None
    return {
        "file": r["file"], "start": r["start"], "end": r["end"], "pos": _playhead(r),
        "index": r["index"], "total": r["n"], "speed": r["speed"],
        "paused": r["paused"], "done": r["done"],
    }


async def replay_player(r):
    """Apply capture records as the playhead reaches them. speed <= 0 is instant."""
    try:
        while r["index"] < r["n"]:
            if r["paused"]:
                await asyncio.sleep(0.1)
                continue
            entry = r["lines"][r["index"]]
            if r["speed"] > 0:
                due = r["anchor_wall"] + (entry["_cap_t"] - r["anchor_cap"]) / r["speed"]
                wait = due - time.time()
                if wait > 0:
                    await asyncio.sleep(min(wait, 0.2))   # short naps keep pause/seek responsive
                    continue
            _apply_replay_entry(entry)
            r["pos"] = max(r["pos"], entry["_cap_t"])
            r["index"] += 1
            if r["index"] % 500 == 0:
                await asyncio.sleep(0)                    # stay responsive during instant playback
        r["done"] = True
        r["pos"] = r["end"]
    except asyncio.CancelledError:
        pass


async def _stop_replay_task():
    global replay_task
    if replay_task:
        replay_task.cancel()
        await asyncio.gather(replay_task, return_exceptions=True)
        replay_task = None


async def _replay_seek(r, fraction):
    """Rebuild the table as it was at a point in the capture, then keep playing."""
    global REPLAY_SESSION, replay_task
    fraction = min(max(fraction, 0.0), 1.0)
    target = r["start"] + fraction * (r["end"] - r["start"])
    await _stop_replay_task()
    SHARED_DEVICES.clear()
    reset_phone_state()
    REPLAY_SESSION += 1
    r["index"] = 0
    r["done"] = False
    while r["index"] < r["n"] and r["lines"][r["index"]]["_cap_t"] <= target:
        _apply_replay_entry(r["lines"][r["index"]])
        r["index"] += 1
        if r["index"] % 500 == 0:
            await asyncio.sleep(0)
    r["pos"] = target
    if r["speed"] <= 0:
        r["paused"] = True       # instant speed would jump straight to the end
    if r["index"] >= r["n"]:
        r["done"] = True
        r["pos"] = r["end"]
    _replay_reanchor(r)
    replay_task = asyncio.create_task(replay_player(r))


async def _end_replay(restart=True):
    """Leave replay mode: drop the replayed table and optionally resume scanning."""
    global REPLAY, REPLAY_SESSION, SYSTEM_STATUS
    await _stop_replay_task()
    pre = REPLAY["pre_engine"] if REPLAY else "LIVE"
    REPLAY = None
    REPLAY_SESSION += 1
    SHARED_DEVICES.clear()
    reset_phone_state()
    if restart:
        APP_CONFIG["engine_mode"] = pre if pre in ("LIVE", "GHOST") else "LIVE"
        await start_scanners()


def _parse_capture(filename, data_text):
    """Device records from a .jsonl capture or an exported .json state, oldest first."""
    records = []
    if filename.lower().endswith(".jsonl"):
        for line in data_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except ValueError:
                continue
            if isinstance(o, dict) and o.get("mac"):
                records.append(o)
    else:
        loaded = json.loads(data_text)
        if isinstance(loaded, dict):
            for mac, d in loaded.items():
                if isinstance(d, dict):
                    d.setdefault("mac", mac)
                    records.append(d)
    out = []
    for o in records:
        try:
            o["_cap_t"] = float(o.get("last_seen"))
        except (TypeError, ValueError):
            continue
        out.append(o)
    out.sort(key=lambda o: o["_cap_t"])
    return out


async def handle_import(request):
    global SYSTEM_STATUS, REPLAY, REPLAY_SESSION, replay_task
    try:
        payload = await request.json()
        filename = payload.get("filename") or "capture"
        data_text = payload.get("data") or ""
        try:
            speed = max(float(payload.get("speed", 0)), 0.0)
        except (TypeError, ValueError):
            speed = 0.0
        if not filename.lower().endswith(".jsonl"):
            speed = 0.0          # an exported state is a single moment: show it at once

        # Parse first, so a bad file leaves the current session untouched.
        lines = _parse_capture(filename, data_text)
        if not lines:
            return web.json_response(
                {"error": "no device records found (expected a SignalTactics capture .jsonl or exported state .json)"},
                status=400)

        # Stop live scanners (and wait for them) and any previous replay.
        for t in active_scanner_tasks: t.cancel()
        if active_scanner_tasks:
            await asyncio.gather(*active_scanner_tasks, return_exceptions=True)
        active_scanner_tasks.clear()
        pre_engine = REPLAY["pre_engine"] if REPLAY else APP_CONFIG.get("engine_mode", "LIVE")
        await _stop_replay_task()

        APP_CONFIG["engine_mode"] = "REPLAY"
        SYSTEM_STATUS = f"REPLAYING: {filename}"
        SHARED_DEVICES.clear()
        reset_phone_state()
        REPLAY_SESSION += 1
        REPLAY = {
            "file": filename, "lines": lines, "n": len(lines), "index": 0,
            "start": lines[0]["_cap_t"], "end": lines[-1]["_cap_t"], "pos": lines[0]["_cap_t"],
            "speed": speed, "paused": False, "done": False, "pre_engine": pre_engine,
        }
        _replay_reanchor(REPLAY)
        replay_task = asyncio.create_task(replay_player(REPLAY))
        return web.json_response({"status": "success", "records": len(lines)})
    except Exception as e:
        return web.json_response({"error": str(e)}, status=500)


async def handle_replay_control(request):
    """POST {"action": "play"|"pause"|"toggle"|"speed"|"seek"|"exit", "value": ...}"""
    try:
        body = await request.json()
    except Exception:
        body = {}
    r = REPLAY
    if r is None:
        return web.json_response({"error": "no replay loaded", "replay": None}, status=400)
    action = body.get("action", "")
    try:
        if action in ("play", "pause", "toggle"):
            if r["done"] and action in ("play", "toggle"):
                r["paused"] = False
                await _replay_seek(r, 0.0)               # play after the end restarts from the top
            else:
                pause = action == "pause" or (action == "toggle" and not r["paused"])
                if pause and not r["paused"]:
                    r["pos"] = _playhead(r)
                    r["paused"] = True
                elif not pause and r["paused"]:
                    r["paused"] = False
                    _replay_reanchor(r)
        elif action == "speed":
            r["pos"] = _playhead(r)
            r["speed"] = max(float(body.get("value", 1)), 0.0)
            _replay_reanchor(r)
        elif action == "seek":
            await _replay_seek(r, float(body.get("value", 0)))
        elif action == "exit":
            await _end_replay(restart=True)
            return web.json_response({"status": "success", "replay": None})
        else:
            return web.json_response({"error": f"unknown action {action!r}"}, status=400)
    except (TypeError, ValueError) as e:
        return web.json_response({"error": f"bad value: {e}"}, status=400)
    return web.json_response({"status": "success", "replay": _replay_status()})


_UI_TEMPLATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui_template.html")
with open(_UI_TEMPLATE, encoding="utf-8") as _uifh:
    HTML_PAYLOAD = _uifh.read()

async def main():
    load_oui()
    # Capture files replayed via /api/import can be tens of MB. aiohttp's
    # default request-body limit is 1 MiB, which rejected large .jsonl loads
    # with HTTP 413 before the handler ran. Raise it so big replays load.
    app = web.Application(client_max_size=512 * 1024 * 1024)
    
    app.router.add_get('/', handle_index)
    app.router.add_post('/api/config', handle_config_post)
    app.router.add_get('/api/data', handle_data)
    app.router.add_get('/api/export', handle_export)
    app.router.add_get('/api/logs', handle_log_stats) 
    app.router.add_post('/api/import', handle_import)
    app.router.add_post('/api/replay', handle_replay_control)
    app.router.add_post('/api/restart_bt', handle_restart_bt)
    app.router.add_post('/api/active_burst', handle_active_burst)
    app.router.add_post('/api/interrogate', handle_interrogate)
    app.router.add_post('/api/record/start', handle_record_start)
    app.router.add_post('/api/record/mark', handle_record_mark)
    app.router.add_post('/api/record/stop', handle_record_stop)
    app.router.add_get('/api/record/file', handle_record_file)
    
    # --- START BACKGROUND TASKS ---
    asyncio.create_task(start_scanners())
    asyncio.create_task(persistence_logger()) 
    
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '0.0.0.0', 8080)
    
    print(f"\n====================================")
    print(f"SIGNAL TACTICS v{APP_VERSION} [{HOST_LABEL}]")
    print(f"Access Radar: http://0.0.0.0:8080")
    print(f"Saving to:    {os.path.join(DATA_DIR, 'captures')}")
    print(f"====================================\n")
    
    await site.start()
    while True: await asyncio.sleep(3600)


if __name__ == '__main__':
    try: asyncio.run(main())
    except KeyboardInterrupt: sys.exit(0)

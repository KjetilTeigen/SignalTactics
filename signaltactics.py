import asyncio
import time
import json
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
    from decoders.BT_GATT import decode_gatt_characteristic, DANGER_SERVICES
except ImportError:
    DANGER_SERVICES = ["00001812"]
    def decode_gatt_characteristic(uuid, raw_bytes):
        return {"label": "HEX", "formatted": f"HEX: {raw_bytes.hex().upper()}", "promote_to_intel": False}

IS_LINUX = platform.system() == "Linux"


# --- Config, helpers, vendor DB, and the decoder registry are split into modules ---
from st_config import (
    HCI_COMMAND_PKT, HCI_EVENT_PKT, OGF_LE_CTL,
    OCF_LE_SET_EXT_SCAN_PARAM, OCF_LE_SET_EXT_SCAN_ENABLE, SOL_HCI, HCI_FILTER,
    APP_CONFIG, HOST_LABEL, CSV_LOG_FILE, TX_POWER_1M, PATH_LOSS_EXP, MAX_HISTORY,
    MFG_DICT, COMMON_UUIDS, APPEARANCE_DICT,
)
from st_vendor import load_oui, download_oui, get_vendor
from st_utils import KalmanFilter, calc_dist, parse_uuids, parse_cod
import decoders.registry as decoder_registry

# --- Shared runtime state (lives in the main process) ---
SHARED_DEVICES = {}
SYSTEM_STATUS = "Initializing Engine..."
active_scanner_tasks = []
EVENTS = []          # recent state-change / proximity events (newest last)
MAX_EVENTS = 150

def log_event(mac, name, kind, text):
    EVENTS.append({"t": int(time.time() * 1000), "mac": mac, "name": name, "kind": kind, "text": text})
    if len(EVENTS) > MAX_EVENTS:
        del EVENTS[:len(EVENTS) - MAX_EVENTS]


# ==========================================
# --- BLUETOOTH MULTI-ADAPTER LOOP ---
# ==========================================

def master_telemetry_callback(device, adv):
    # 1. Capture basic telemetry
    addr = device.address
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
    
    # 2. Extract best possible name for decoding logic
    best_name = device.name or adv.local_name or ""
    name_upper = best_name.upper()
    
    # 3. Get Kernel/D-Bus metadata (if available)
    dbus_props = {}
    if hasattr(device, 'details') and isinstance(device.details, dict):
        dbus_props = device.details.get('props', device.details)
    
    # 4. Identity & Manufacturer Setup
    addr_type = str(dbus_props.get("AddressType", "public"))
    vendor_name = get_vendor(addr, addr_type)
    detected_type = ""
    intel_tags = []
    mfg_parsed = []
    
    if adv.manufacturer_data:
        try:
            for k, v in adv.manufacturer_data.items():
                comp_id = f"{k:04X}"
                comp_name = MFG_DICT.get(comp_id, "")
                hex_val = v.hex().upper()
                
                extra_tag = ""
                
                # 🥽 META QUEST DECODER
                if comp_id == "058E": 
                    detected_type = "Meta / Oculus Quest"
                    try:
                        # Convert Hex to ASCII to get the Serial Number
                        sn = bytes.fromhex(hex_val).decode('utf-8', errors='ignore').strip()
                        if sn.isalnum() and len(sn) > 5:
                            intel_tags.append(f"🎫 SN: {sn}")
                    except: pass
                    
                # 📺 SAMSUNG TV DECODER (POWER STATE TRACKER)
                elif comp_id == "0075": 
                    if hex_val.startswith("4204"): 
                        detected_type = "Samsung SmartTV"
                        
                        # Extract the embedded secondary MAC address
                        if len(hex_val) >= 22:
                            mac_embed = f"{hex_val[10:12]}:{hex_val[12:14]}:{hex_val[14:16]}:{hex_val[16:18]}:{hex_val[18:20]}:{hex_val[20:22]}"
                            intel_tags.append(f"🔗 SEC-MAC: {mac_embed}")
                            
                        # TV Power State Extraction & Debouncing
                        if len(hex_val) >= 8:
                            state_byte = hex_val[6:8]
                            current_time = time.time()
                            
                            # 1. If we see "20", the TV is definitely ON. Record the timestamp.
                            if state_byte == "20": 
                                SHARED_DEVICES.setdefault(addr, {})['last_active'] = current_time
                                intel_tags.append("📺 STATUS: SCREEN ON / ACTIVE 🟢")
                                extra_tag = " [ACTIVE]"
                            
                            # 2. If we see "01" (Art Mode/Standby)...
                            elif state_byte == "01": 
                                # Check if the TV was just recently "Active" (within the last 2 minutes)
                                last_active = SHARED_DEVICES.get(addr, {}).get('last_active', 0)
                                
                                if (current_time - last_active) < 120:
                                    # It's multiplexing! Ignore the 01 and keep the Active tag.
                                    intel_tags.append("📺 STATUS: SCREEN ON / ACTIVE 🟢")
                                    extra_tag = " [ACTIVE]"
                                else:
                                    # It's been 2+ minutes since a '20' pulse. It's truly in Standby.
                                    if "FRAME" in name_upper:
                                        intel_tags.append("📺 STATUS: ART MODE / STANDBY 🟡")
                                        extra_tag = " [ART MODE]"
                                    else:
                                        intel_tags.append("📺 STATUS: STANDBY / SCREEN OFF 🟡")
                                        extra_tag = " [STANDBY]"
                                        
                            # 3. Background Sync (usually happens when screen is off)
                            elif state_byte == "80": 
                                intel_tags.append("📺 STATUS: IDLE / BACKGROUND ⚪")
                                extra_tag = " [IDLE]"
                                
                            else:
                                intel_tags.append(f"📺 STATUS: UNKNOWN (0x{state_byte})")

                # 💤 SOC RADIO (SAMSUNG DEEP SLEEP CATCHER)
                elif comp_id in ["001D", "000F"]: # Qualcomm AND Broadcom
                    if hex_val == "00014C":
                        # 🛡️ TRUE ANTI-FLAP LOGIC
                        current_intel = SHARED_DEVICES.get(addr, {}).get("intel", [])
                        is_active = any("ACTIVE 🟢" in t or "ART MODE" in t for t in current_intel)
                        
                        # If the TV recently told us it is ON or in Art Mode, DROP this packet entirely.
                        if is_active:
                            continue 
                            
                        if "TV" in name_upper or "FRAME" in name_upper or "SAMSUNG" in name_upper:
                            detected_type = "Samsung SmartTV"
                            intel_tags.append("📺 STATUS: DEEP SLEEP (SOC OFF) 🔴")
                            extra_tag = " [DEEP SLEEP]"
                        else:
                            detected_type = "SmartTV Radio (Deep Sleep)"
                            intel_tags.append("📺 STATUS: DEEP SLEEP (SOC OFF) 🔴")
                            extra_tag = " [DEEP SLEEP]"

                # 📺 LG TV DECODER
                elif comp_id == "00C4": 
                    detected_type = "LG Smart TV"
                    # Extract the raw byte array (e.g., b'\x1f4\x15\x13\x17\xfd\x80')
                    if len(v) >= 5:
                        # Isolate the state signature (Indices 2, 3, and 4)
                        state_signature = v[2:5].hex().upper()
                        
                        # Check for presence of A/V services to distinguish Standby modes
                        has_av_services = len(adv.service_uuids) > 2 if adv.service_uuids else False
                        
                        if state_signature == "151317":
                            intel_tags.append("📺 POWER: ON 🟢")
                            extra_tag = " [POWER: ON 🟢]"
                        elif state_signature == "141216" and has_av_services:
                            intel_tags.append("📺 [POWER: STANDBY (Ready) 🟡")
                            extra_tag = " [POWER: STANDBY (Ready) 🟡]"
                        elif state_signature == "141216" and not has_av_services:
                            intel_tags.append("📺 [POWER: DEEP STANDBY 🔴")
                            extra_tag = " [POWER: DEEP STANDBY 🔴]"
                        else:
                            extra_tag = f" [STATE: {state_signature}]"

                # 📺 ANDROID TV (TELIA / ALTIBOX / GOOGLE CAST) DECODER
                elif comp_id in ["00E0", "01A6"]:
                    # Check if the name matches known Android TV hardware
                    if any(keyword in name_upper for keyword in ["TV", "BOX", "ALTIBOX", "TELIA", "CHROMECAST"]):
                        detected_type = "Android TV / Set-Top Box"
                        icon = "📺"
                        intel_tags.append("📺 STATUS: AWAKE / CAST READY 🟢")
                        extra_tag = " [AWAKE]"
                        # Note: When Android TV boxes sleep, they usually stop broadcasting this entirely.
                
                # 🍎 APPLE DECODER (STRICT TX POWER & HARDWARE CLASS ID)
                elif comp_id == "004C": 
                    if hex_val.startswith("0215") and len(hex_val) >= 44: 
                        detected_type = "iBeacon"
                        
                    # 0x09 = AirDrop
                    elif hex_val.startswith("09"): 
                        intel_tags.append("🍎 ACTIVE: AIRDROP")
                        detected_type = "Apple AirDrop"
                        
                    # 0x0C = Handoff / Universal Clipboard
                    # 0x0F = Wi-Fi Password Sharing / Nearby
                    elif hex_val.startswith("0C") or hex_val.startswith("0F"):
                        intel_tags.append("🍎 ACTIVE: HANDOFF / WI-FI SHARE")
                        
                        # v[0]=Type, v[1]=Length. The Device Class is in v[2] or v[3]
                        if len(v) >= 4:
                            class_candidates = [v[2], v[3]]
                            
                            if 0x02 in class_candidates:
                                detected_type = "Apple iPhone"
                                icon = "📱"
                            elif 0x03 in class_candidates:
                                detected_type = "Apple iPad"
                                icon = "📝"
                            elif 0x01 in class_candidates or 0x09 in class_candidates:
                                detected_type = "Apple Mac"
                                icon = "💻"
                            else:
                                detected_type = "Apple iOS/Mac Device"
                        else:
                            detected_type = "Apple iOS/Mac Device"

                    # 0x10 = Generic Nearby Info & Watch Status
                    elif hex_val.startswith("10"): 
                        if hex_val.startswith("1005") and len(v) >= 4 and (v[2] & 0x20):
                            current_tx = adv.tx_power
                            if current_tx is None and isinstance(device.details, dict):
                                current_tx = device.details.get('props', device.details).get("TxPower", "N/A")
                            
                            if current_tx == 0 or current_tx == "N/A":
                                detected_type = "Apple Watch"
                                icon = "⌚"
                                wrist_byte = v[3]
                                if wrist_byte & 0x80:
                                    intel_tags.append("🔒 STATUS: ON WRIST / UNLOCKED")
                                    extra_tag = " [ACTIVE 🟢]"
                                else:
                                    intel_tags.append("🔌 STATUS: OFF WRIST / LOCKED")
                                    extra_tag = " [STANDBY ⚪]"
                            else:
                                intel_tags.append("📱 ACTIVE: DEVICE PROXY")
                                detected_type = "Apple Device"
                                
                        elif hex_val.startswith("1002"):
                            intel_tags.append("🍎 ACTIVE: AIRPODS/AUDIO")
                            detected_type = "Apple AirPods/Audio"
                        else:
                            intel_tags.append("🍎 ACTIVE: NEARBY INFO")
                            detected_type = "Apple Device"
                            
                    # 0x12 = Continuity Heartbeat / Device State (FindMy & AirTag Support)
                    elif hex_val.startswith("12"): 
                        # v[1] is the length. 0x19 (25 bytes) means it is an Offline FindMy Beacon
                        if len(v) >= 2 and v[1] == 0x19:
                            intel_tags.append("🍎 ACTIVE: FINDMY OFFLINE BEACON")
                            detected_type = "Apple FindMy Device"
                            icon = "📍"  
                        else:
                            intel_tags.append("🍎 ACTIVE: CONTINUITY HEARTBEAT")
                            
                            # In type 0x12, byte 3 (v[3]) is the explicit Hardware Class ID
                            if len(v) >= 4:
                                device_class = v[3]
                                if device_class == 0x02:
                                    detected_type = "Apple iPhone"
                                    icon = "📱"
                                elif device_class == 0x03:
                                    detected_type = "Apple iPad"
                                    icon = "📝"
                                elif device_class == 0x01 or device_class == 0x09:
                                    detected_type = "Apple Mac"
                                    icon = "💻"
                                # 🛡️ THE AIRTAG FIX: Class 00 = Accessory (Safe/With Owner)
                                elif device_class == 0x00:
                                    detected_type = "Apple AirTag / Accessory"
                                    icon = "🏷️"
                                    intel_tags.append("🏷️ STATUS: WITH OWNER / SAFE")
                                else:
                                    detected_type = f"Apple Device (Class: {hex(device_class)})"
                            else:
                                detected_type = "Apple iOS/Mac Device"
                    # --- APPLE FALLBACKS ---
                    elif hex_val.startswith("16"): 
                        intel_tags.append("🍎 ACTIVE: NEARBY ACTION"); detected_type = "Apple Nearby Device"
                    elif hex_val.startswith("0F"): 
                        intel_tags.append("🍎 ACTIVE: FINDMY NETWORK"); detected_type = "Apple FindMy Network"
                    elif not detected_type: 
                        detected_type = "Apple Device"



                # 🏢 ARUBA ENTERPRISE DECODER (100% VERIFIED)
                elif comp_id == "011B": 
                    detected_type = "Aruba Infrastructure"
                    if hex_val.startswith("0A"):
                        intel_tags.append("🏢 OS: ARUBAOS 10 (AOS10)")
                        if len(hex_val) == 34:
                            detected_type = "Aruba AP-735 (Wi-Fi 7)"
                            intel_tags.append("📶 HW: WI-FI 7 (700-SERIES)")
                        if len(v) >= 17:
                            suffix = v[15:17].decode('ascii', errors='ignore')
                            if not suffix.isalnum(): suffix = v[15:17].hex().upper()
                            intel_tags.append(f"🆔 AP-SUFFIX: {suffix}")
                            
                    elif hex_val.startswith("12"): 
                        intel_tags.append("🍎 ACTIVE: NEARBY/CONTINUITY"); detected_type = "Apple iOS/Mac Device"
                    elif hex_val.startswith("16"): 
                        intel_tags.append("🍎 ACTIVE: NEARBY ACTION"); detected_type = "Apple Nearby Device"
                    elif hex_val.startswith("0F"): 
                        intel_tags.append("🍎 ACTIVE: FINDMY NETWORK"); detected_type = "Apple FindMy Network"
                    elif not detected_type: 
                        detected_type = "Apple Device"

                
                # 💻 MICROSOFT DECODER
                elif comp_id == "0006": 
                    if hex_val.startswith("0401"): detected_type = "Microsoft/Jabra Accessory"
                    elif hex_val.startswith("03"): detected_type = "Windows PC / Device"

                # 🏢 ARUBA ENTERPRISE DECODER
                elif comp_id == "011B": 
                    detected_type = "Aruba Infrastructure"
                    
                    # 0x0A = Aruba OS 10 (AOS10) Management Beacon
                    if hex_val.startswith("0A"):
                        intel_tags.append("🏢 OS: ARUBAOS 10 (AOS10)")
                        
                        # Signature check: 17 bytes (34 hex chars) = Wi-Fi 7 / 700-Series
                        if len(hex_val) == 34:
                            detected_type = "AP-735"
                            intel_tags.append("📶 HW: WI-FI 7 (700-SERIES)")
                        else:
                            detected_type = "Aruba Access Point"

                        # ID Extraction: Last 2 bytes are the Radio Suffix (e.g., 'qE')
                        if len(v) >= 17:
                            suffix = v[15:17].decode('ascii', errors='ignore')
                            if not suffix.isalnum(): suffix = v[15:17].hex().upper()
                            intel_tags.append(f"🆔 AP-SUFFIX: {suffix}")

                        # Operational State (Byte 9)
                        if len(v) >= 10:
                            if v[9] == 0x82: intel_tags.append("🔵 MGMT: CONSOLE ACTIVE")
                            elif v[9] == 0x02: intel_tags.append("🟢 MGMT: PRODUCTION")

                # 🎧/📺 SONY DECODER
                elif comp_id == "012D": 
                    # Grab a temporary name to check product lines
                    temp_name = str(device.name or adv.local_name or "").upper()
                    
                    if "WH-" in temp_name or "WF-" in temp_name or "MDR-" in temp_name or "INZONE" in temp_name or "SRS-" in temp_name:
                        detected_type = "Sony Audio Device"
                        intel_tags.append("🎧 SONY AUDIO")
                        # 040001 is standard standby/beaconing for Sony audio
                        if hex_val.startswith("040001"): extra_tag = " [BEACONING 🟡]"
                            
                    elif "TV" in temp_name or "BRAVIA" in temp_name:
                        detected_type = "Sony Smart TV"
                        intel_tags.append("📺 SONY TV")
                        
                    else:
                        detected_type = "Sony Device"
                
                if comp_name: mfg_parsed.append(f"{comp_id} ({comp_name}){extra_tag}:{hex_val}")
                else: mfg_parsed.append(f"{comp_id}{extra_tag}:{hex_val}")
        except: pass
        
    mfg_hex = " | ".join(mfg_parsed)

    svc_data_hex = ""
    if adv.service_data:
        try:
            svc_data_hex = " | ".join([f"{str(k).split('-')[0].upper()}:{v.hex().upper()}" for k, v in adv.service_data.items()])
            
            # 🥽 META QUEST STATE TRACKER
            if "FEB8" in svc_data_hex:
                if "2301" in svc_data_hex: intel_tags.append("🥽 STATUS: OFF FACE / ASLEEP")
                elif "2300" in svc_data_hex or "2302" in svc_data_hex: intel_tags.append("🥽 STATUS: IN USE / ACTIVE")
            
            # 🎧 SONY / FAST PAIR TRACKER
            if "FE26" in svc_data_hex or "FE2C" in svc_data_hex:
                if not detected_type: detected_type = "Google Fast Pair Device"
                
                if "Sony" in vendor_name or "LE_WH" in best_name:
                    detected_type = "Sony Audio Device"
                    intel_tags.append("⚡ FAST PAIR ACTIVE")
                    
            elif not detected_type:
                if "FE9F" in svc_data_hex: detected_type = "Google Beacon"
        except: pass
        
    services_count = len(adv.service_uuids) if adv.service_uuids else 0
    best_name = device.name or adv.local_name or ""
    mfg_hex = " | ".join(mfg_parsed)
    svc_data_hex = " | ".join([f"{str(k).split('-')[0].upper()}:{v.hex().upper()}" for k, v in adv.service_data.items()]) if adv.service_data else ""
    services_count = len(adv.service_uuids) if adv.service_uuids else 0

    
    # 2. Deep Linux / BlueZ Kernel Extraction (D-Bus)
    dbus_props = {}
    if isinstance(device.details, dict):
        dbus_props = device.details.get('props', device.details)
        
    addr_type = str(dbus_props.get("AddressType", "N/A"))
    resolved = bool(dbus_props.get("Resolved", False))
    icon = str(dbus_props.get("Icon", ""))
    paired = bool(dbus_props.get("Paired", False))
    connected = bool(dbus_props.get("Connected", False))
    trusted = bool(dbus_props.get("Trusted", False))
    blocked = bool(dbus_props.get("Blocked", False))
    svc_resolved = bool(dbus_props.get("ServicesResolved", False))
    modalias = str(dbus_props.get("Modalias", ""))
    alias = str(dbus_props.get("Alias", ""))
    legacy_pairing = bool(dbus_props.get("LegacyPairing", False))
    
    raw_class = str(dbus_props.get("Class", ""))
    ble_class = parse_cod(raw_class) if raw_class else ""
    
    # --- EXTRACT UUIDS EARLY SO OVERRIDES CAN USE THEM ---
    dbus_uuids = dbus_props.get("UUIDs", [])
    adv_uuids = adv.service_uuids if adv.service_uuids else []
    combined_uuids = list(set(list(dbus_uuids) + list(adv_uuids)))
    uuid_names = " | ".join(parse_uuids(combined_uuids))
    
    # --- TACTICAL OVERRIDE FOR TVs / STBs / SMARTTHINGS ---
    known_name = SHARED_DEVICES.get(addr, {}).get("name", "")
    best_name = device.name or adv.local_name or known_name
    name_upper = best_name.upper()
    
    # 0. ABSOLUTE APPLE HARDWARE OVERRIDE (Must be checked first)
    if "v004C" in modalias:
        if "p7808" in modalias or "p7807" in modalias:
            if ble_class == "Phone" or icon == "phone":
                detected_type = "Apple iPhone"
                icon = "📱"
                # 🚗 NEW FORENSIC RULE: iAP2 / CarPlay Signature
                if "deca-fade-deca-deafdecacafe" in str(combined_uuids).lower():
                    if "🚗 CAPABILITY: CARPLAY / iAP2 READY" not in intel_tags:
                        intel_tags.append("🚗 CAPABILITY: CARPLAY / iAP2 READY")
            else:
                detected_type = "Apple Mac"
                icon = "💻"
                if "🍏 HW: MACBOOK PRO (VERIFIED)" not in intel_tags:
                    intel_tags.append("🍏 HW: MACBOOK PRO (VERIFIED)")
        else:
            detected_type = "Apple Mac/Device"
            icon = "💻"
            
    # 1. Catch Android Box "Phones" (Only if not Apple hardware)
    elif ble_class == "Phone" or icon == "phone":
        if "TV" in name_upper or "BOX" in name_upper or "STB" in name_upper:
            ble_class = "Set-Top Box / TV"
            icon = "video-display"
            detected_type = "Android TV / STB"
            
    # 2. Catch Windows PCs
    elif ble_class == "Computer" or icon == "computer":
        if "-DESKTOP" in name_upper or name_upper.startswith("DESKTOP-"):
            detected_type = "Windows Desktop PC"
            icon = "💻"
            if "💻 OS: WINDOWS (DESKTOP)" not in intel_tags: intel_tags.append("💻 OS: WINDOWS (DESKTOP)")
        elif "-LAPTOP" in name_upper or name_upper.startswith("LAPTOP-"):
            detected_type = "Windows Laptop"
            icon = "💻"
            if "💻 OS: WINDOWS (LAPTOP)" not in intel_tags: intel_tags.append("💻 OS: WINDOWS (LAPTOP)")
        else:
            detected_type = "Computer / Workstation"
            
    # 3. Force TVs, WebOS, Frames, and Telia Boxes
    elif "TV" in name_upper or "FRAME" in name_upper or "WEBOS" in name_upper or "TELIA" in name_upper or "BOX" in name_upper:
        ble_class = ble_class if ble_class else "Set-Top Box / TV"
        icon = "video-display" # Forces the 📺 emoji
        if not detected_type:
            detected_type = "Smart TV / STB"
            
    # 4. Samsung SmartThings (Usually TVs or Soundbars)
    elif "SMARTTHINGS" in name_upper:
        ble_class = "Smart Home Device"
        icon = "video-display" # Forces the 📺 emoji
        if not detected_type:
            detected_type = "Samsung SmartThings"

    # 5. Catch Hamina Tusk / Clip
    elif "HAMINA" in name_upper or "TUSK" in name_upper:
        detected_type = "Hamina Wi-Fi/BLE Tool"
        icon = "🦭" # Closest to a Walrus! 
        intel_tags.append("🦭 HAMINA HARDWARE")

    # 6. Catch Flipper Zero (Name or RPC Service)
    elif "FLIPPER" in name_upper:
        detected_type = "Flipper Zero"
        icon = "🐬"
        intel_tags.append("🐬 MULTI-TOOL: FLIPPER ZERO")

    # 7. 🐾 TRACTIVE GPS PET TRACKER DECODER
    elif "20130001-0719-4b6e-be5d-158ab92fa5a4" in str(combined_uuids).lower():
        detected_type = "Tractive GPS Pet Tracker"
        icon = "🐾" 
        intel_tags.append("🐕/🐈 ACTIVE: TRACTIVE PET COLLAR")
        
        # The broadcast name is usually the unique device ID
        if len(name_upper) == 8 and name_upper.isalnum():
            intel_tags.append(f"🏷️ TRACKER ID: {name_upper}")
            
        # Parse the FFFF MAC leak
        if adv.manufacturer_data and 65535 in adv.manufacturer_data:
            try:
                raw_mac = adv.manufacturer_data[65535].hex().upper()
                if len(raw_mac) == 12:
                    intel_tags.append(f"📡 BEACON MAC: {raw_mac[:2]}:{raw_mac[2:4]}:{raw_mac[4:6]}:{raw_mac[6:8]}:{raw_mac[8:10]}:{raw_mac[10:12]}")
            except: pass

    # 8. BLUETOOTH CLASSIC / ANDROID PROFILE HEURISTICS ---
    # Fetch the UUIDs safely directly from dbus_props first
    dbus_uuids_str = str(dbus_props.get("UUIDs", [])).lower()
    
    if ble_class == "Phone" or icon == "phone" or "android" in vendor_name.lower():
        # Check for Personal Area Network / Bluetooth Tethering
        if "00001116" in dbus_uuids_str or "00001115" in dbus_uuids_str:
            intel_tags.append("🌐 CAPABILITY: BLUETOOTH TETHERING / PAN")
            
        # Check for Smartwatch / Car Sync Protocols
        if "0000112f" in dbus_uuids_str or "00001132" in dbus_uuids_str:
            intel_tags.append("🚗 SYNC: PHONEBOOK / SMS ACCESS ACTIVE")
            
        # Check for Discoverable / Public exposure
        if addr_type == "public" and "private" not in vendor_name.lower():
            intel_tags.append("⚠️ STATE: DISCOVERABLE / PUBLIC MAC")

    # 9. CLASS OF DEVICE (CoD) DECODER ---
    device_class = dbus_props.get("Class")
    if device_class:
        # Convert decimal class to Hex (e.g., 5898764 -> 0x5A020C)
        hex_class = f"0x{device_class:06X}"
        
        # Extract the Major Service Class (Bits 13-23)
        service_class = (device_class >> 13) & 0x7FF
        
        capabilities = []
        if service_class & (1 << 4): capabilities.append("Networking")
        
        # 🛡️ LAZY FIRMWARE FILTER: Android TV boxes falsely claim smartphone features
        is_tv_or_stb = "TV" in detected_type or "STB" in detected_type
        
        if service_class & (1 << 6): 
            if not is_tv_or_stb:
                capabilities.append("Mic/Camera")
                
        if service_class & (1 << 7): 
            if not is_tv_or_stb:
                capabilities.append("File Transfer")
        
        if service_class & (1 << 9):
            if not is_tv_or_stb:
                capabilities.append("Telephony")
        
        if capabilities:
            cap_string = ", ".join(capabilities)
            intel_tags.append(f"⚙️ HARDWARE: {cap_string}")
    
    raw_appearance = dbus_props.get("Appearance", "")
    appearance_str = ""
    if raw_appearance != "":
        try:
            app_int = int(raw_appearance)
            appearance_str = APPEARANCE_DICT.get(app_int, str(app_int))
        except:
            appearance_str = str(raw_appearance)
    

    # --- Community decoder registry: let drop-in passive decoders enrich this device ---
    try:
        _ctx = {
            "addr": addr, "name": best_name, "vendor": vendor_name,
            "mfg_hex": mfg_hex, "svc_data_hex": svc_data_hex,
            "uuid_names": uuid_names, "service_count": services_count,
            "ble_class": ble_class, "icon": icon,
            "detected_type": detected_type, "intel": intel_tags,
        }
        decoder_registry.run_passive(_ctx)
        detected_type = _ctx.get("detected_type", detected_type)
        icon = _ctx.get("icon", icon)
        ble_class = _ctx.get("ble_class", ble_class)
        intel_tags = _ctx.get("intel", intel_tags)
    except Exception:
        pass

    tx_power = adv.tx_power if adv.tx_power is not None else dbus_props.get("TxPower", "N/A")

    if addr not in SHARED_DEVICES:
        SHARED_DEVICES[addr] = {
            "mac": addr, "name": "Unknown Device", "vendor": vendor_name,
            "kf": KalmanFilter(), "history": [], "last_seen": time.time(),
            "velocity": 0, "mfg": mfg_hex, "tx": tx_power, "services": services_count,
            "svc_data": svc_data_hex, "addr_type": addr_type, "resolved": resolved, "icon": icon,
            "appearance": appearance_str, "paired": paired, "connected": connected, "trusted": trusted, 
            "modalias": modalias, "alias": alias, "ble_class": ble_class, "legacy": legacy_pairing,
            "blocked": blocked, "svc_resolved": svc_resolved, "uuid_names": uuid_names,
            "intel": intel_tags 
        }
    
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
        saved_gatt_intel = [tag for tag in dev.get("intel", []) if tag.startswith("🎯")]
        dev["intel"] = list(set(intel_tags + saved_gatt_intel))
    
    dev["velocity"] = round(smooth_rssi - old_rssi, 2)
    dev["rssi"] = round(smooth_rssi, 1)
    dev["distance"] = calc_dist(smooth_rssi, tx_power)
    dev["last_seen"] = time.time()
    
    # --- Behaviour decoding: emit events when a device changes state ---
    _dname = dev.get("name", "")
    _state_tag = next((t for t in dev.get("intel", []) if ("POWER" in t.upper() or "STANDBY" in t.upper() or "WORN" in t.upper() or "REMOVED" in t.upper())), "")
    _sig = f"{_dname}|{_state_tag}"
    _prev_sig = dev.get("_state_sig")
    if _prev_sig is not None and _prev_sig != _sig and _state_tag:
        log_event(addr, _dname, "state", f"{_dname}: {_state_tag}")
    dev["_state_sig"] = _sig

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
    SYSTEM_STATUS = f"✅ [{engine}] Active on: {', '.join(APP_CONFIG['adapters'])}"
    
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
        self.details = {"props": {"AddressType": addr_type, "Icon": "ghost"}} # 🥷 Icon trigger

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

async def ghost_adapter_scanner(adapter_name):
    loop = asyncio.get_running_loop()
    dev_id = int(adapter_name.replace("hci", ""))
    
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
            
        def send_hci_cmd(ogf, ocf, payload):
            opcode = (ogf << 10) | ocf
            header = struct.pack("<B H B", HCI_COMMAND_PKT, opcode, len(payload))
            try: sock.send(header + payload)
            except: pass

        ext_passive_params = struct.pack("<B B B B H H", 0x00, 0x00, 0x01, 0x00, 0x0060, 0x0030)
        send_hci_cmd(OGF_LE_CTL, OCF_LE_SET_EXT_SCAN_PARAM, ext_passive_params)
        ext_enable_scan = struct.pack("<B B H H", 0x01, 0x00, 0x0000, 0x0000)
        send_hci_cmd(OGF_LE_CTL, OCF_LE_SET_EXT_SCAN_ENABLE, ext_enable_scan)
        
        while True:
            try:
                data = await loop.sock_recv(sock, 255)
                if not data or len(data) < 3 or data[0] != HCI_EVENT_PKT: continue
                
                if data[1] == 0x3E: 
                    subevent = data[3]
                    if subevent == 0x02: 
                        addr_type_flag = data[6]
                        mac = ":".join(f"{b:02X}" for b in reversed(data[7:13]))
                        payload = data[14 : 14 + data[13]]
                        rssi = struct.unpack("b", bytes([data[-1]]))[0]
                        
                        name, mfg, svc, uuids, tx = parse_raw_ad(payload)
                        adv = MockAdvData(name, mfg, svc, uuids, tx, rssi)
                        dev = MockBLEDevice(mac, name, "random" if addr_type_flag else "public")
                        master_telemetry_callback(dev, adv)

                    elif subevent == 0x0D: 
                        addr_type_flag = data[7]
                        mac = ":".join(f"{b:02X}" for b in reversed(data[8:14]))
                        rssi = struct.unpack("b", bytes([data[18]]))[0]
                        data_len = data[28]
                        payload = data[29 : 29 + data_len] if data_len > 0 else b""
                        
                        name, mfg, svc, uuids, tx = parse_raw_ad(payload)
                        adv = MockAdvData(name, mfg, svc, uuids, tx, rssi)
                        dev = MockBLEDevice(mac, name, "random" if addr_type_flag else "public")
                        master_telemetry_callback(dev, adv)
            except asyncio.CancelledError:
                break
            except BlockingIOError:
                await asyncio.sleep(0.01)
                
    except Exception as e:
        print(f"GHOST MODE FAILED: {e}")
    finally:
        try:
            ext_disable_scan = struct.pack("<B B H H", 0x00, 0x00, 0x0000, 0x0000)
            send_hci_cmd(OGF_LE_CTL, OCF_LE_SET_EXT_SCAN_ENABLE, ext_disable_scan)
            sock.close()
        except: pass

# ==========================================
# --- BURST LOGIC - GET DEVICE NAMES ---
# ==========================================

# --- BURST LOGIC ---
is_bursting = False

async def run_active_burst():
    global is_bursting, SYSTEM_STATUS
    is_bursting = True
    
    # 1. Save the current state so we know what to revert to
    previous_engine = APP_CONFIG.get("engine_mode", "GHOST")
    previous_active = APP_CONFIG.get("active_scan", False)
    
    # 2. Force the Engine into LIVE (Active) Mode
    APP_CONFIG["engine_mode"] = "LIVE"
    APP_CONFIG["active_scan"] = True
    SYSTEM_STATUS = "🔥 ACTIVE BURST: 15s DEEP SCAN..."
    await start_scanners()
    
    # 3. Keep the scanner hot for 15 seconds
    await asyncio.sleep(15)
    
    # 4. Revert to the previous passive state
    APP_CONFIG["engine_mode"] = previous_engine
    APP_CONFIG["active_scan"] = previous_active
    SYSTEM_STATUS = f"✅ Burst complete. Returned to {previous_engine}."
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
    try:
        async with BleakClient(mac, timeout=10.0) as client:
            if not client.is_connected:
                SHARED_DEVICES[mac]["gatt_data"] = ["❌ Connection Failed / Target rejected."]
                return

            gatt_log = ["✅ CONNECTED. Extracting GATT..."]
            
            for service in client.services:
                short_svc = service.uuid.split('-')[0].zfill(8).lower()
                if short_svc in DANGER_SERVICES: continue

                for char in service.characteristics:
                    if "read" in char.properties:
                        try:
                            await asyncio.sleep(0.05)
                            payload = await client.read_gatt_char(char.uuid)
                            res = decode_gatt_characteristic(char.uuid, bytes(payload))
                            decoded = res["formatted"]
                            gatt_log.append(f"└ 🔓 {decoded}")
                            
                            if res["promote_to_intel"]:
                                badge = f"🎯 {decoded}"
                                if badge not in SHARED_DEVICES[mac]["intel"]:
                                    SHARED_DEVICES[mac]["intel"].append(badge)
                        except: pass

            SHARED_DEVICES[mac]["gatt_data"] = gatt_log
            
    except BleakError as e:
        SHARED_DEVICES[mac]["gatt_data"] = [f"❌ BLE Stack Rejected: {str(e)}"]

async def run_interrogation(mac):
    global SHARED_DEVICES
    if mac not in SHARED_DEVICES: return

    SHARED_DEVICES[mac]["gatt_data"] = ["⚡ Interrogation Initialized..."]

    try:
        await asyncio.wait_for(_interrogate_logic(mac), timeout=15.0)
    except asyncio.TimeoutError:
        SHARED_DEVICES[mac]["gatt_data"] = ["❌ TIMEOUT: Radio locked or target vanished."]
    except Exception as e:
        SHARED_DEVICES[mac]["gatt_data"] = [f"❌ Error: {str(e)}"]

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
    page = HTML_PAYLOAD.replace("__HOST_LABEL__", HOST_LABEL)
    return web.Response(text=page, content_type='text/html')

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
                
        # [ ... keep your REPLAY cleanup logic here ... ]

        if restart_needed:
            SYSTEM_STATUS = f"🔄 Restarting array as [{APP_CONFIG['engine_mode']}]..."
            asyncio.create_task(start_scanners())
            
        return web.json_response({"status": "success", "config": APP_CONFIG})
    except Exception as e:
        return web.json_response({"status": "error", "msg": str(e)}, status=400)

async def handle_data(request):
    current_time = time.time()
    active = {}
    
    # 5-Minute Purge Timer (300 seconds)
    PURGE_THRESHOLD = 300 
    
    for mac, dev in list(SHARED_DEVICES.items()):
        if (current_time - dev["last_seen"]) > PURGE_THRESHOLD:
            del SHARED_DEVICES[mac]
            continue

        active[mac] = {
            "mac": dev["mac"], "name": dev["name"], "vendor": dev["vendor"],
            "rssi": dev["rssi"], "distance": dev["distance"], 
            "history": dev["history"], "velocity": dev["velocity"],
            "lastSeen": dev["last_seen"], "mfg": dev["mfg"],
            "tx": dev["tx"], "services": dev["services"], "svc_data": dev["svc_data"],
            "addr_type": dev.get("addr_type", "N/A"), "resolved": dev.get("resolved", False), "icon": dev.get("icon", ""),
            "appearance": dev.get("appearance", ""), "paired": dev.get("paired", False), 
            "connected": dev.get("connected", False), "trusted": dev.get("trusted", False), "modalias": dev.get("modalias", ""),
            "alias": dev.get("alias", ""), "ble_class": dev.get("ble_class", ""), "legacy": dev.get("legacy", False),
            "blocked": dev.get("blocked", False), "svc_resolved": dev.get("svc_resolved", False), "uuid_names": dev.get("uuid_names", ""),
            "intel": dev.get("intel", []),
            "gatt_data": dev.get("gatt_data", [])
        }
    return web.json_response({
        "status": SYSTEM_STATUS, 
        "devices": active, 
        "serverTime": current_time,
        "events": EVENTS[-60:],
        "config": {
            "alertThreshold": APP_CONFIG["alert_threshold"], 
            "adapters": ", ".join(APP_CONFIG["adapters"]),
            "engine": APP_CONFIG.get("engine_mode", "LIVE"),
            "activeScan": APP_CONFIG.get("active_scan", False)
        }
    })

async def handle_restart_bt(request):
    global SYSTEM_STATUS, active_scanner_tasks
    SYSTEM_STATUS = "⚠️ RESTARTING BLUEZ SERVICE..."
    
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
        now_dt = datetime.now()
        now_date_str = now_dt.strftime("%Y-%m-%d")
        now_ts = time.time()

        if now_date_str != current_log_date:
            current_log_date = now_date_str
            logged_trackers.clear() 

        log_filename = f"capture_{current_log_date}.jsonl"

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
                        "gatt_data": list(dev.get("gatt_data") or [])
                    }
                    f.write(json.dumps(entry) + "\n")
                    logged_trackers[mac] = last_seen 
            
        except Exception as e:
            # If the scanner crashes, force a hardware reset via OS
            print(f"⚠️ Scanner crash detected: {e}. Resetting adapter {adapter_name}...")
            if scanner:
                try: await scanner.stop()
                except: pass
            
            # Restart the physical Bluetooth interface
            os.system(f"hciconfig {adapter_name} down")
            await asyncio.sleep(2)
            os.system(f"hciconfig {adapter_name} up")
            
            await asyncio.sleep(5)

async def handle_log_stats(request):
    """Endpoint to check the current log file status."""
    current_log = f"capture_{datetime.now().strftime('%Y-%m-%d')}.jsonl"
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
                "history": dev.get("history", []),
                "gatt_data": dev.get("gatt_data", [])
            }
        return web.json_response(safe_payload)
    except Exception as e:
        return web.json_response({"error": str(e)}, status=500)

# Add this global variable near the top with active_scanner_tasks = []
replay_task = None

async def run_replay(lines):
    global SHARED_DEVICES
    if not lines: return
    
    start_time = time.time()
    first_log_time = lines[0]["last_seen"]
    
    for entry in lines:
        mac = entry["mac"]
        # Wait to simulate real-time capture delays
        target_wait = (entry["last_seen"] - first_log_time) - (time.time() - start_time)
        if target_wait > 0: await asyncio.sleep(target_wait)
        
        # Shift timestamps to 'now' so UI doesn't think they are dead
        time_shift = time.time() - entry["last_seen"]
        entry["last_seen"] += time_shift
        for h in entry.get("history", []):
            h["t"] += (time_shift * 1000)
            
        SHARED_DEVICES[mac] = entry

async def handle_import(request):
    global SYSTEM_STATUS, SHARED_DEVICES, replay_task
    try:
        payload = await request.json()
        filename = payload.get("filename", "")
        data_text = payload.get("data", "")
        
        # Kill live scanners
        for t in active_scanner_tasks: t.cancel()
        active_scanner_tasks.clear()
        if replay_task: replay_task.cancel()
        
        APP_CONFIG["engine_mode"] = "REPLAY"
        SYSTEM_STATUS = f"⏪ REPLAYING: {filename}"
        SHARED_DEVICES.clear()

        # Route logic based on file type
        if filename.endswith(".jsonl"):
            lines = [json.loads(line) for line in data_text.strip().split('\n') if line]
            replay_task = asyncio.create_task(run_replay(lines))
        else:
            SHARED_DEVICES.update(json.loads(data_text))
            
        return web.json_response({"status": "success"})
    except Exception as e:
        return web.json_response({"error": str(e)}, status=500)


_UI_TEMPLATE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui_template.html")
with open(_UI_TEMPLATE, encoding="utf-8") as _uifh:
    HTML_PAYLOAD = _uifh.read()

async def main():
    load_oui()
    app = web.Application()
    
    app.router.add_get('/', handle_index)
    app.router.add_post('/api/config', handle_config_post)
    app.router.add_get('/api/data', handle_data)
    app.router.add_get('/api/export', handle_export)
    app.router.add_get('/api/logs', handle_log_stats) 
    app.router.add_post('/api/import', handle_import)
    app.router.add_post('/api/restart_bt', handle_restart_bt)
    app.router.add_post('/api/active_burst', handle_active_burst)
    app.router.add_post('/api/interrogate', handle_interrogate)
    
    # --- START BACKGROUND TASKS ---
    asyncio.create_task(start_scanners())
    asyncio.create_task(persistence_logger()) 
    
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, '0.0.0.0', 8080)
    
    print(f"\n====================================")
    print(f"📡 SIGNAL TACTICS [{HOST_LABEL}] - Saving all to JSONL")
    print(f"Access Radar: http://0.0.0.0:8080")
    print(f"====================================\n")
    
    await site.start()
    while True: await asyncio.sleep(3600)


if __name__ == '__main__':
    try: asyncio.run(main())
    except KeyboardInterrupt: sys.exit(0)

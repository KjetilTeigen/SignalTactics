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


# --- BLUETOOTH CORE SPECIFICATION CONSTANTS (GHOST MODE) ---
HCI_COMMAND_PKT = 0x01
HCI_EVENT_PKT = 0x04
OGF_LE_CTL = 0x08
OCF_LE_SET_EXT_SCAN_PARAM = 0x0041
OCF_LE_SET_EXT_SCAN_ENABLE = 0x0042
SOL_HCI = getattr(socket, 'SOL_HCI', 0)
HCI_FILTER = 2


# ==========================================
# --- SIGNAL TACTICS CONFIGURATION ---
# ==========================================

APP_CONFIG = {
    "engine_mode": "GHOST" if IS_LINUX else "LIVE",
    "adapters": ["hci0"] if IS_LINUX else ["default"],         
    "active_scan": False if IS_LINUX else True,         
    "alert_threshold": 0.1,       
    "csv_logging": True           
}

CSV_LOG_FILE = "tactical_log.csv"
TX_POWER_1M = -59  
PATH_LOSS_EXP = 2.5 
MAX_HISTORY = 60                      

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
OUI_FILE = "oui.csv"

# Known Manufacturer Company IDs (Expanded for Deep Identity)
MFG_DICT = {
    "004C": "Apple, Inc.", "0006": "Microsoft", "058E": "Meta / Oculus",
    "0075": "Samsung", "01A6": "Google", "00E0": "Google / Nest",
    "0087": "Garmin", "001D": "Qualcomm", "02F9": "Garmin",
    "012D": "Sony Corporation", "00C4": "LG Electronics",
    "065A": "Zound Industries (Marshall)", "0377": "Mesh Node/Smart Device",
    "000F": "Broadcom"
}

# Standard 16-bit / 32-bit UUID Decoder Ring
COMMON_UUIDS = {
    "1800": "Generic Access", "1801": "Generic Attribute", "180A": "Device Info",
    "180F": "Battery", "1812": "HID (Keyboard/Mouse)", "180D": "Heart Rate", 
    "1809": "Health Thermometer", "1818": "Cycling Power", "1819": "Location/Nav", 
    "1822": "Pulse Oximeter", "1823": "Weight Scale", "1824": "Transport Discovery",
    "FE9F": "Google", "FE8F": "Apple", "FD6F": "Contact Tracing", "FE99": "Polo",
    "FE2C": "Google Fast Pair", "FE19": "Google", "FE33": "Mi Band", "FEBE": "Bose",
    "FEE3": "Anki", "FEED": "Tile", "FEA0": "Google", "FE03": "Amazon",
    "0000110A": "A2DP Audio Source", "0000110B": "A2DP Audio Sink", 
    "0000111E": "Handsfree", "00001108": "Headset", "0000110D": "Advanced Audio", 
    "0000110E": "AV Remote Control", "00001112": "Headset AG", 
    "0000111F": "Handsfree AG", "00001124": "Apple HID", "00001200": "Apple PnP",
    "3082": "Flipper Zero RPC",
    "00001105": "OBEX Object Push",
    "0000110C": "A/V Remote Target", 
    "00001115": "PAN Network User",
    "00001116": "Network Access Point (Hotspot)",
    "0000112F": "Phonebook Access",
    "00001132": "Message Access (SMS)",
    "00001200": "PnP Information (Hardware ID Leak)"
}

# Appearance ID Decoder
APPEARANCE_DICT = {
    64: "Phone", 128: "Computer", 192: "Watch", 256: "Clock",
    320: "Display", 512: "Tag", 832: "Heart Rate Sensor", 896: "Blood Pressure",
    960: "HID (Keyboard/Mouse)", 1088: "Barcode Scanner", 3136: "Audio Device",
    3200: "Headphones", 3264: "Hearing Aid", 3328: "Speaker", 3392: "Portable Audio"
}

# High-Value Target OUI Prefixes
CUSTOM_HVT_OUIS = {
    "001370": "Jabra", "1C48CE": "Jabra", "501AA5": "Jabra", "70BF92": "Jabra", 
    "9CDF03": "Jabra", "E0036B": "Jabra", "002345": "Jabra", "1C48F9": "Jabra", 
    "745C4B": "Jabra", "B4C4FC": "Jabra", "4CDE31": "Jabra", "086332": "Jabra", 
    "40DA20": "Jabra", "4E652E": "Jabra", "4E0A84": "Jabra", "4D0222": "Jabra", 
    "000B95": "Jabra", "001F45": "Jabra", "002784": "Jabra", "0050C2": "Jabra", 
    "10C6FC": "Jabra", "2C72C3": "Jabra", "3C970E": "Jabra", "50C2E8": "Jabra", 
    "7C9EBD": "Jabra", "9C5322": "Jabra", "A4D18C": "Jabra", "B8D812": "Jabra", 
    "C89E43": "Jabra", "DCA632": "Jabra", "E0D464": "Jabra", "F4CE36": "Jabra",
    "001111": "Medtronic (Medical)", "001B1F": "Medtronic (Medical)",
    "001014": "Abbott / St. Jude", "0025A6": "Biotronik (Medical)"
}

KNOWN_IDENTITIES = {
    "AA:BB:CC:DD:EE:FF": "Target Alpha (Known)",
}

# ==========================================
# --- CORE ENGINE ---
# ==========================================

SHARED_DEVICES = {}
OUI_DB = {}
SYSTEM_STATUS = "Initializing Engine..."
active_scanner_tasks = []

class KalmanFilter:
    def __init__(self, process_variance=0.001, measurement_variance=10.0):
        self.q = process_variance
        self.r = measurement_variance
        self.x = None
        self.p = 1.0

    def update(self, measurement):
        if self.x is None:
            self.x = measurement
            return self.x
        p_prior = self.p + self.q
        k = p_prior / (p_prior + self.r)
        self.x = self.x + k * (measurement - self.x)
        self.p = (1 - k) * p_prior
        return self.x

def load_oui():
    global OUI_DB
    if os.path.exists(OUI_FILE):
        try:
            with open(OUI_FILE, mode='r', encoding='utf-8') as f:
                reader = csv.reader(f)
                next(reader)
                for row in reader:
                    if len(row) >= 3: OUI_DB[row[1].upper()] = row[2]
            OUI_DB.update(CUSTOM_HVT_OUIS)
        except Exception:
            if os.path.exists(OUI_FILE): os.remove(OUI_FILE)
            download_oui()
    else:
        download_oui()

def download_oui():
    global OUI_DB
    try:
        headers = {'User-Agent': 'Mozilla/5.0'}
        req = urllib.request.Request(OUI_URL, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as response:
            content = response.read().decode('utf-8')
            with open(OUI_FILE, 'w', encoding='utf-8') as f:
                f.write(content)
            reader = csv.reader(io.StringIO(content))
            next(reader)
            for row in reader:
                if len(row) >= 3: OUI_DB[row[1].upper()] = row[2]
        OUI_DB.update(CUSTOM_HVT_OUIS)
    except Exception as e:
        OUI_DB = {"__ERROR__": str(e)}
        OUI_DB.update(CUSTOM_HVT_OUIS)

def get_vendor(mac, addr_type="public"):
    if mac.upper() in KNOWN_IDENTITIES:
        return KNOWN_IDENTITIES[mac.upper()]
    
    # Never perform IEEE lookups on explicitly randomized MACs
    if addr_type.lower() == "random":
        return "Private (Randomized MAC)"
        
    # Legacy fallback for standard IEEE locally administered bit
    if len(mac) >= 2 and mac[1].lower() in "26ae":
        return "Private (Hidden Vendor)"
        
    prefix = mac.replace(":", "")[:6].upper()
    return OUI_DB.get(prefix, "Unknown / Unregistered")

def calc_dist(rssi):
    return round(10**((TX_POWER_1M - rssi) / (10 * PATH_LOSS_EXP)), 2)

def parse_uuids(uuid_list):
    names = []
    for u in uuid_list:
        u_upper = u.upper()
        short_uuid = u_upper[4:8] if len(u_upper) >= 36 and u_upper.endswith("-0000-1000-8000-00805F9B34FB") else u_upper
        if short_uuid in COMMON_UUIDS: names.append(COMMON_UUIDS[short_uuid])
        elif u_upper in COMMON_UUIDS: names.append(COMMON_UUIDS[u_upper])
        elif len(short_uuid) == 4: names.append(f"0x{short_uuid}")
    return list(set(names))

def parse_cod(cod_val):
    try:
        if not cod_val: return ""
        cod = int(cod_val)
        major_class = (cod >> 8) & 0x1F
        classes = {
            1: "Computer", 2: "Phone", 3: "Network AP",
            4: "Audio/Video", 5: "Peripheral", 6: "Imaging",
            7: "Wearable", 8: "Toy", 9: "Health Device"
        }
        return classes.get(major_class, f"0x{cod:06X}")
    except:
        return str(cod_val)

# ==========================================
# --- BLUETOOTH MULTI-ADAPTER LOOP ---
# ==========================================

def master_telemetry_callback(device, adv):
    # 1. Capture basic telemetry
    addr = device.address
    rssi = adv.rssi
    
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
    dev["distance"] = calc_dist(smooth_rssi)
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
    dev["distance"] = calc_dist(smooth_rssi)
    dev["last_seen"] = time.time()
    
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
    return web.Response(text=HTML_PAYLOAD, content_type='text/html')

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


HTML_PAYLOAD = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>SignalTactics WLANPi</title>
    <script src="https://cdn.plot.ly/plotly-2.27.0.min.js"></script>
    <style>
        :root { --bg: #0b0e14; --panel: #13171f; --accent: #ff003c; --text: #c9d1d9; --sub: #8b949e; --green: #5cd65c; --border: #242b38; --alert: #d60032; }
        body { margin: 0; background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; display: flex; height: 100vh; width: 100vw; overflow: hidden; }
        
        .sidebar { width: 340px; background: var(--panel); padding: 20px; border-right: 1px solid var(--border); display: flex; flex-direction: column; flex-shrink: 0; z-index: 10; overflow-y: auto;}
        .main { flex: 1; position: relative; display: flex; justify-content: center; align-items: center; background: radial-gradient(circle at center, #1b2129 0%, #0b0e14 100%); overflow: hidden; }
        .right-panel { width: 600px; background: var(--panel); border-left: 1px solid var(--border); display: flex; flex-direction: column; flex-shrink: 0; }

        .status-box { padding: 10px; border-radius: 6px; background: rgba(92, 214, 92, 0.1); border: 1px solid var(--green); color: var(--green); margin-bottom: 20px; font-weight: bold; font-size: 0.95rem; }
        
        .search-box, .cfg-select { width: 100%; padding: 10px; background: #0b0e14; border: 1px solid var(--border); border-radius: 6px; color: white; box-sizing: border-box; outline: none; font-size: 0.95rem; }
        
        .target-hud { background: rgba(255, 0, 60, 0.05); border: 2px solid var(--accent); padding: 15px; border-radius: 8px; text-align: center; margin-bottom: 15px; display: none; }
        .target-hud h1 { margin: 5px 0; font-size: 2.2rem; letter-spacing: -1px; text-shadow: 0 0 10px rgba(255,0,60,0.5); }

        button { width: 100%; padding: 10px; background: #21262d; color: white; border: 1px solid var(--border); border-radius: 6px; cursor: pointer; font-size: 0.95rem; font-weight: bold; transition: 0.2s; }
        button:hover { background: #30363d; }
        button.hunt { background: var(--accent); border: none; margin-bottom: 8px; }
        button.hunt:hover { background: #d60032; }
        button.export { background: transparent; border: 1px solid var(--sub); color: var(--sub); font-size: 0.85rem; margin-top: auto; }

        .table-wrap { flex: 1; overflow-y: auto; overflow-x: hidden; }
        table { width: 100%; border-collapse: collapse; table-layout: fixed; }
        th { text-align: left; color: var(--sub); font-size: 0.85rem; padding: 12px 10px; border-bottom: 1px solid var(--border); position: sticky; top: 0; background: var(--panel); text-transform: uppercase; z-index: 5; }
        td { padding: 12px 10px; border-bottom: 1px solid #1a202a; vertical-align: middle; word-wrap: break-word; }
        
        tbody tr { cursor: pointer; transition: background 0.1s; }
        tbody tr:hover { background: #242b38; }
        .row-hovered { background: #1f2a3d !important; border-left: 3px solid #5cd65c; }
        .row-targeted { background: rgba(255, 0, 60, 0.1) !important; border-left: 3px solid var(--accent); }
        .row-dead { opacity: 0.35; filter: grayscale(100%); }
        
        @keyframes pulseAlert { 0% { background: rgba(214, 0, 50, 0.0); } 50% { background: rgba(214, 0, 50, 0.2); } 100% { background: rgba(214, 0, 50, 0.0); } }
        .row-alert { animation: pulseAlert 1.5s infinite; border-left: 3px solid var(--alert); }
        .alert-badge { background: var(--alert); color: white; padding: 2px 5px; border-radius: 4px; font-size: 0.65rem; font-weight: bold; margin-left: 6px; vertical-align: middle; }

        .mac-label { font-family: monospace; color: var(--sub); font-size: 0.9rem; display: block; margin-top: 5px; }
        .vel-pos { color: var(--green); font-weight: bold; } .vel-neg { color: var(--accent); font-weight: bold; }
        .meta-tag { font-size: 0.8rem; margin-top: 5px; line-height: 1.4; word-break: break-all; font-family: monospace; background: rgba(255,255,255,0.05); padding: 3px 5px; border-radius: 4px; display: inline-block; margin-right: 5px;}
        
        #trend-container { background: #0b0e14; border-bottom: 1px solid var(--border); display: none; flex-direction: column; flex-shrink: 0; padding-bottom: 10px;}
        #trend-box { height: 180px; width: 100%; }
        .trend-stats { display: flex; justify-content: space-around; font-size: 0.85rem; color: var(--sub); padding: 0 20px; }
        .trend-stats strong { color: white; font-size: 1.05rem; margin-left: 5px; }

        #radar-ui { width: 100%; height: 100%; max-width: 95vh; max-height: 95vh; }

        .legend { margin-top: 20px; margin-bottom: 20px; font-size: 0.8rem; color: var(--sub); display: grid; grid-template-columns: 1fr 1fr; gap: 12px 8px; }
        .legend-item { display: flex; align-items: center; gap: 6px; white-space: nowrap; cursor: pointer; transition: opacity 0.2s; }
        .legend-item:hover { opacity: 0.8; }
        .legend-item.dimmed { opacity: 0.25; filter: grayscale(100%); }
        .dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; }
    </style>
</head>
<body>
    <div class="sidebar">
        <h2 style="margin: 0 0 15px 0; display: flex; align-items: center; gap: 10px; font-size: 1.25rem;">
            📡 SignalTactics 
            <span style="font-size: 0.75rem; background: var(--accent); padding: 2px 6px; border-radius: 4px; color:white;">WLANPi</span>
        </h2>
        <div id="sys-status" class="status-box">SYNCING...</div>
        
        <div style="background: #0b0e14; padding: 12px; border-radius: 8px; border: 1px solid var(--border); margin-bottom: 15px;">
            <h3 style="margin: 0 0 10px 0; font-size: 0.8rem; color: var(--sub); text-transform: uppercase; letter-spacing: 1px;">⚙️ Engine Config</h3>

            <label style="font-size: 0.75rem; color: var(--sub); display: block; margin-bottom: 5px;">HCI Engine</label>
            <select id="cfg-engine" class="cfg-select" style="margin-bottom: 15px;">
                <option value="LIVE">LIVE (Bleak D-Bus)</option>
                <option value="GHOST">GHOST (Raw Bare-Metal HCI)</option>
            </select>
            
            <label style="font-size: 0.75rem; color: var(--sub); display: block; margin-bottom: 5px;">HCI Adapters</label>
            <input type="text" id="cfg-adapters" class="search-box" style="margin-bottom: 15px; padding: 8px; font-family: monospace; font-size: 0.9rem;" placeholder="e.g., hci0, hci1">

            <label style="font-size: 0.75rem; color: var(--sub); display: block; margin-bottom: 5px;">Proximity Alert (<span id="cfg-thresh-val" style="color: white; font-weight: bold;">3.0</span>m)</label>
            <input type="range" id="cfg-thresh" min="0.1" max="25" step="0.1" style="width: 100%; margin-bottom: 15px;">
            
            <button id="btn-apply-cfg" style="background: #1f6feb; border-color: #1f6feb; margin-bottom: 0;">APPLY</button>
            <button id="btn-active-burst" style="background: #f0883e; border: none; margin-top: 10px; color: #0b0e14; font-weight: bold;">🔥 15s ACTIVE BURST</button>
            <button id="btn-restart-bt" style="background: var(--alert); border: none; margin-top: 10px;">⚠️ RESTART BLUEZ</button>
        </div>

        <label style="color:var(--sub); font-size:0.85rem; display:flex; align-items:center; gap:8px; margin-bottom: 15px; cursor: pointer;">
            <input type="checkbox" id="cfg-freeze" style="accent-color: var(--accent); transform: scale(1.2);"> ❄️ Freeze List Sorting
        </label>

        <select id="cfg-sort" class="cfg-select" style="margin-bottom: 10px;">
            <option value="rssi">Sort By: Signal (RSSI)</option>
            <option value="dist">Sort By: Distance</option>
            <option value="name">Sort By: Identity / Name</option>
        </select>

        <input type="text" id="search" class="search-box" style="margin-bottom: 15px;" placeholder="🔍 Search Identity...">

        <div class="target-hud" id="hud">
            <div id="hud-name" style="color:var(--accent); font-weight:bold; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">LOCKED</div>
            <h1 id="hud-dist">0.0m</h1>
            <div id="hud-meta" style="font-size: 0.85rem; color: var(--sub)">RSSI: -- | VEL: -- | TX: --</div>
            
            <button id="btn-interrogate" style="background:#1f6feb; border:none; margin-top:10px; color:white; font-weight:bold;">⚡ DEEP INTERROGATE</button>
            <div id="hud-gatt" style="text-align:left; font-family:monospace; font-size:0.75rem; color:var(--green); margin-top:10px; max-height:150px; overflow-y:auto; display:none; background:rgba(0,0,0,0.5); padding:8px; border-radius:4px; border-left: 2px solid #1f6feb;"></div>
        </div>

        <button id="drop-target" class="hunt" style="display:none;">DROP LOCK</button>
        
        <div class="legend" id="radar-legend">
            <div class="legend-item" onclick="toggleFilter('apple')"><span class="dot" style="background:#00f2ff"></span> Apple</div>
            <div class="legend-item" onclick="toggleFilter('android')"><span class="dot" style="background:#3fb950"></span> Android/Google</div>
            <div class="legend-item" onclick="toggleFilter('samsung')"><span class="dot" style="background:#1f6feb"></span> Samsung</div>
            <div class="legend-item" onclick="toggleFilter('microsoft')"><span class="dot" style="background:#9d68dc"></span> Microsoft/PC</div>
            <div class="legend-item" onclick="toggleFilter('sony')"><span class="dot" style="background:#ff7b72"></span> Sony</div>
            <div class="legend-item" onclick="toggleFilter('meta')"><span class="dot" style="background:#d2a8ff"></span> Meta/Quest VR</div>
            <div class="legend-item" onclick="toggleFilter('audio')"><span class="dot" style="background:#f0883e"></span> Audio/Headsets</div>
            <div class="legend-item" onclick="toggleFilter('known')"><span class="dot" style="background:#f2e05a"></span> Other Known</div>
            <div class="legend-item" onclick="toggleFilter('private')"><span class="dot" style="background:#8b949e"></span> Private/Hidden</div>
            <div class="legend-item" style="cursor: default;"><span class="dot" style="background:#ff003c; border: 1px solid white;"></span> Target Locked</div>
        </div>
        
        <button onclick="exportData()" class="export">💾 EXPORT JSON STATE</button>
        <input type="file" id="file-upload" accept=".json,.jsonl" style="display: none;">
        <button onclick="document.getElementById('file-upload').click()" class="export" style="margin-top: 10px;">📂 LOAD / REPLAY CAPTURE</button>
    </div>

    <div class="main">
        <div id="radar-ui"></div>
    </div>

    <div class="right-panel">
        <div id="trend-container">
            <div id="trend-box"></div>
            <div class="trend-stats">
                <div>Last: <strong id="stat-last">--</strong></div>
                <div>Min: <strong id="stat-min">--</strong></div>
                <div>Max: <strong id="stat-max">--</strong></div>
            </div>
        </div>
        <div class="table-wrap">
            <table>
                <colgroup>
                    <col style="width: 58%;">
                    <col style="width: 22%;">
                    <col style="width: 20%;">
                </colgroup>
                <thead><tr><th>IDENTITY / MAC / TELEMETRY</th><th>RSSI</th><th>DIST</th></tr></thead>
                <tbody id="device-table"></tbody>
            </table>
        </div>
    </div>

    <script>
        let currentTarget = "NONE";
        let hoveredMac = "NONE";
        let searchQuery = "";
        let globalData = [];
        let activeFilter = null;
        
        let configLoaded = false;
        let alertThreshold = 3.0;
        
        // Sorting Caches to prevent "Jumping" UI rows
        let cachedSortOrder = [];
        let lastSortTime = 0;
        let currentSortMode = "rssi";
        
        // D-Bus Icon to Emoji Mapper
        const iconMap = {
            "ghost": "🥷",
            "audio-headset": "🎧", "audio-headphones": "🎧", "audio-card": "🔊", 
            "phone": "📱", "computer": "💻", "video-display": "📺", 
            "wearable": "⌚", "input-keyboard": "⌨️", "input-mouse": "🖱️", 
            "camera": "📷", "multimedia-player": "▶️", "network-wireless": "📶"
        };
        
        const threshSlider = document.getElementById('cfg-thresh');
        const threshVal = document.getElementById('cfg-thresh-val');
        threshSlider.oninput = (e) => { threshVal.innerText = parseFloat(e.target.value).toFixed(1); };
        
        document.getElementById('cfg-sort').onchange = (e) => {
            currentSortMode = e.target.value;
            lastSortTime = 0; // Force immediate re-sort
            updateUI();
        };

        document.getElementById('btn-apply-cfg').onclick = async () => {
            const btn = document.getElementById('btn-apply-cfg');
            btn.innerText = "APPLYING..."; 
            
            await fetch('/api/config', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    adapters: document.getElementById('cfg-adapters').value, 
                    threshold: parseFloat(threshSlider.value),
                    engine: document.getElementById('cfg-engine').value
                })
            });
            
            alertThreshold = parseFloat(threshSlider.value);
            updateUI();
            setTimeout(() => { btn.innerText = "APPLY"; }, 1000);
        };

        document.getElementById('btn-restart-bt').onclick = async () => {
            if(!confirm("Are you sure? This will momentarily blind the radar while the Bluetooth daemon resets.")) return;
            
            const btn = document.getElementById('btn-restart-bt');
            const originalText = btn.innerText;
            btn.innerText = "RESTARTING..."; btn.style.opacity = "0.7";
            
            await fetch('/api/restart_bt', { method: 'POST' });
            
            setTimeout(() => { btn.innerText = originalText; btn.style.opacity = "1"; }, 4000);
        };

        document.getElementById('btn-active-burst').onclick = async () => {
            const btn = document.getElementById('btn-active-burst');
            if (btn.disabled) return;
            
            btn.disabled = true;
            let timeLeft = 15;
            btn.innerText = `🔥 BURSTING... (${timeLeft}s)`;
            btn.style.opacity = "0.7";
            
            await fetch('/api/active_burst', { method: 'POST' });
            
            const timer = setInterval(() => {
                timeLeft--;
                if (timeLeft > 0) {
                    btn.innerText = `🔥 BURSTING... (${timeLeft}s)`;
                } else {
                    clearInterval(timer);
                    btn.disabled = false;
                    btn.innerText = "🔥 15s ACTIVE BURST";
                    btn.style.opacity = "1";
                }
            }, 1000);
        };
        
        document.getElementById('search').oninput = (e) => { 
            searchQuery = e.target.value.toLowerCase(); 
            lastSortTime = 0; 
            updateUI(); 
        }
        document.getElementById('drop-target').onclick = () => { currentTarget = "NONE"; updateUI(); }

        function getAngle(m) {
            let h = 0; for(let i = 0; i < m.length; i++) h = m.charCodeAt(i) + ((h << 5) - h);
            return Math.abs(h) % 360;
        }

        function getDeviceType(dv) {
            const combo = `${dv.vendor} ${dv.name} ${dv.mfg}`.toLowerCase();
            
            // 1. Check specific form-factors first so they don't get swallowed by general brands
            if(combo.includes('zound') || combo.includes('marshall') || combo.includes('jabra') || combo.includes('audio') || combo.includes('headset') || combo.includes('sound') || combo.includes('wh-')) return 'audio';
            if(combo.includes('meta') || combo.includes('oculus') || combo.includes('quest')) return 'meta';
            
            // 2. Check general tech brands next
            if(combo.includes('apple')) return 'apple';
            if(combo.includes('google') || combo.includes('android')) return 'android';
            if(combo.includes('samsung')) return 'samsung';
            if(combo.includes('microsoft') || combo.includes('windows')) return 'microsoft';
            if(combo.includes('sony')) return 'sony';
            
            // 3. Fallbacks
            if(dv.vendor.toLowerCase().includes('private') || dv.vendor.toLowerCase().includes('unknown')) return 'private';
            return 'known';
        }

        function getGroupColor(dv) {
            const t = getDeviceType(dv);
            if(t === 'apple') return '#00f2ff';
            if(t === 'android') return '#3fb950';
            if(t === 'samsung') return '#1f6feb';
            if(t === 'microsoft') return '#9d68dc';
            if(t === 'sony') return '#ff7b72';
            if(t === 'meta') return '#d2a8ff';
            if(t === 'audio') return '#f0883e';
            if(t === 'private') return '#8b949e';
            return '#f2e05a';
        }

        function toggleFilter(filterType) {
            // Toggle off if clicking the currently active filter
            activeFilter = (activeFilter === filterType) ? null : filterType;
            
            // Dim inactive legend items
            document.querySelectorAll('#radar-legend .legend-item').forEach(item => {
                if (!item.hasAttribute('onclick')) return; // Skip "Target Locked"
                if (activeFilter === null) {
                    item.classList.remove('dimmed');
                } else {
                    item.classList.toggle('dimmed', !item.getAttribute('onclick').includes(activeFilter));
                }
            });
            
            lastSortTime = 0; // Force immediate resort
            updateUI();
        }

        async function exportData() {
            try {
                const r = await fetch('/api/export');
                if (!r.ok) throw new Error('Network response was not ok');
                const d = await r.json();
                const blob = new Blob([JSON.stringify(d, null, 2)], {type: 'application/json'});
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a'); a.href = url; a.download = `WLANPi_SignalTactics_State_${Date.now()}.json`; a.click();
            } catch (err) {
                console.error("JSON Export Failed: ", err);
                alert("JSON Export failed. See browser console for details.");
            }
        }

        Plotly.newPlot('radar-ui', [{
            type: 'scatterpolar', mode: 'lines', r: [20, 20, 20, 20], theta: [0, 90, 180, 270], line: {color: 'transparent'}, hoverinfo: 'none', showlegend: false
        }], {
            polar: { bgcolor: 'transparent', radialaxis: { range: [0, 20], gridcolor: '#242b38', color: '#8b949e', ticksuffix: 'm', nticks: 5, angle: 45 }, angularaxis: { gridcolor: '#242b38', color: '#8b949e', rotation: 90, direction: "clockwise" }},
            margin: {t:30, b:30, l:30, r:30}, paper_bgcolor: 'transparent', showlegend: false
        });

        document.getElementById('radar-ui').on('plotly_click', function(data){
            if(data.points.length > 0 && data.points[0].customdata) {
                currentTarget = data.points[0].customdata; updateUI();
            }
        });

        const tbody = document.getElementById('device-table');
        tbody.addEventListener('click', (e) => {
            const tr = e.target.closest('tr');
            if(tr && tr.dataset.mac) { currentTarget = tr.dataset.mac; updateUI(); }
        });
        tbody.addEventListener('mouseover', (e) => {
            const tr = e.target.closest('tr');
            const mac = tr ? tr.dataset.mac : 'NONE';
            if(hoveredMac !== mac && tr) { hoveredMac = mac; updateRadar(); }
        });
        tbody.addEventListener('mouseleave', (e) => { hoveredMac = 'NONE'; updateRadar(); });

        document.getElementById('file-upload').addEventListener('change', async (e) => {
            const file = e.target.files[0];
            if (!file) return;
            const text = await file.text();
            
            document.getElementById('sys-status').innerText = "LOADING REPLAY...";
            
            await fetch('/api/import', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ filename: file.name, data: text })
            });
        });

 function getFilteredDevs() {
            let devs = [...globalData];
            
            if (activeFilter) {
                devs = devs.filter(dv => getDeviceType(dv) === activeFilter);
            }

            if(searchQuery) {
                // 1. Clean the input: replace commas with spaces, and split into individual words
                const searchTerms = searchQuery.replace(/,/g, ' ').split(/\\s+/).filter(w => w.length > 0);
                
                devs = devs.filter(x => {
                    // 2. Smash all the device's data into one giant lowercase text block
                    const deviceDataString = [
                        x.mac, 
                        x.name, 
                        x.vendor, 
                        x.mfg, 
                        x.svc_data, 
                        (x.intel ? x.intel.join(" ") : "")
                    ].join(" ").toLowerCase();
                    
                    // 3. Keep the device ONLY if *every* search term is found somewhere in its data
                    return searchTerms.every(term => deviceDataString.includes(term));
                });
            }
            
            const now = Date.now();
            const isFrozen = document.getElementById('cfg-freeze') ? document.getElementById('cfg-freeze').checked : false;

            // ANTI-JUMPING SORT ALGORITHM (Updates every 3 seconds)
            if (isFrozen) {
                devs.sort((a,b) => {
                    if (a.mac === currentTarget) return -1; 
                    if (b.mac === currentTarget) return 1;
                    
                    let idxA = cachedSortOrder.indexOf(a.mac);
                    let idxB = cachedSortOrder.indexOf(b.mac);
                    if(idxA === -1) idxA = 9999;
                    if(idxB === -1) idxB = 9999;
                    return idxA - idxB;
                });
            } else if (now - lastSortTime > 3000 || searchQuery.length > 0 || currentSortMode === "name") {
                devs.sort((a,b) => {
                    if (a.mac === currentTarget) return -1; 
                    if (b.mac === currentTarget) return 1;  

                    // 1. DROP DEAD DEVICES TO THE BOTTOM (>120 seconds)
                    const isDeadA = (now / 1000 - a.lastSeen) > 120;
                    const isDeadB = (now / 1000 - b.lastSeen) > 120;
                    if (isDeadA !== isDeadB) return isDeadA ? 1 : -1;
                    
                    // 2. NORMAL SORTING FOR ACTIVE DEVICES
                    if (currentSortMode === "rssi") return b.rssi - a.rssi;
                    if (currentSortMode === "dist") return a.distance - b.distance;
                    if (currentSortMode === "name") return a.name.localeCompare(b.name);
                    return 0;
                });
                
                if (searchQuery.length === 0) {
                    cachedSortOrder = devs.map(d => d.mac);
                    lastSortTime = now;
                }
            } else {
                devs.sort((a,b) => {
                    // Keep dead devices at the bottom even during UI cache ticks
                    const isDeadA = (now / 1000 - a.lastSeen) > 60;
                    const isDeadB = (now / 1000 - b.lastSeen) > 60;
                    if (isDeadA !== isDeadB) return isDeadA ? 1 : -1;

                    let idxA = cachedSortOrder.indexOf(a.mac);
                    let idxB = cachedSortOrder.indexOf(b.mac);
                    if(idxA === -1) idxA = 9999;
                    if(idxB === -1) idxB = 9999;
                    if(idxA === idxB) return b.rssi - a.rssi;
                    return idxA - idxB;
                });
            }
            
            return devs;
        }

        function updateTable() {
            let devs = getFilteredDevs();
            let h = '';
            devs.forEach(dv => {
                const isT = dv.mac === currentTarget;
                const isAlert = dv.distance <= alertThreshold;
                
                const age = (Date.now() / 1000) - dv.lastSeen;
                const isDead = age > 120; 
                
                let rowClass = isT ? 'row-targeted' : '';
                if(isAlert && !isT) rowClass += ' row-alert';
                if(isDead && !isT) rowClass += ' row-dead';
                
                const vClass = dv.velocity > 0 ? 'vel-pos' : 'vel-neg';
                
                // Deep Kernel Telemetry UI Assembly
                let typeColor = dv.addr_type === 'public' ? 'color:#ff7b72;' : 'color:#d2a8ff;';
                let typeTag = dv.addr_type !== "N/A" ? `<div class="meta-tag" style="${typeColor}">[MAC] ${dv.addr_type.toUpperCase()}</div>` : '';
                let irkTag = dv.resolved ? `<div class="meta-tag" style="color:#ff003c; border: 1px solid #ff003c;">[IRK] TRUE IDENTITY RESOLVED</div>` : '';
                
                let aliasTag = dv.alias && dv.alias !== dv.name ? `<div class="meta-tag" style="color:#d2a8ff;">[ALIAS] ${dv.alias}</div>` : '';
                let classTag = dv.ble_class ? `<div class="meta-tag" style="color:#8b949e;">[CLASS: ${dv.ble_class}]</div>` : '';
                
                let dispIcon = iconMap[dv.icon] || dv.icon;
                let iconTag = dv.icon ? `<div class="meta-tag" style="color:#e6edf3; font-size:1rem; border:none; padding:0;">${dispIcon}</div>` : '';
                
                let appTag = dv.appearance ? `<div class="meta-tag" style="color:#8b949e;">[APP: ${dv.appearance}]</div>` : '';
                let uuidTag = dv.uuid_names ? `<div class="meta-tag" style="color:#f0883e;">[UUIDs] ${dv.uuid_names}</div>` : '';
                let mfgTag = dv.mfg ? `<div class="meta-tag" style="color:#e6edf3;">[MFG] ${dv.mfg}</div>` : '';
                let svcTag = dv.services > 0 ? `<div class="meta-tag" style="color:#1f6feb;">[SVC] ${dv.services} UUIDs</div>` : '';
                let svcDataTag = dv.svc_data ? `<div class="meta-tag" style="color:#a5d6ff;">[SVC DATA] ${dv.svc_data}</div>` : '';
                let txTag = dv.tx !== "N/A" ? `<div class="meta-tag" style="color:#5cd65c;">[TX POWER] ${dv.tx} dBm</div>` : '';
                
                let pairedTag = dv.paired ? `<div class="meta-tag" style="color:#ff7b72;">[PAIRED]</div>` : '';
                let connTag = dv.connected ? `<div class="meta-tag" style="color:#5cd65c;">[CONNECTED]</div>` : '';
                let trustTag = dv.trusted ? `<div class="meta-tag" style="color:#f2e05a;">[TRUSTED]</div>` : '';
                let modTag = dv.modalias ? `<div class="meta-tag" style="color:#8b949e;">[MOD: ${dv.modalias}]</div>` : '';
                let legTag = dv.legacy ? `<div class="meta-tag" style="color:#ff7b72;">[LEGACY PAIRING]</div>` : '';
                let blockTag = dv.blocked ? `<div class="meta-tag" style="color:#ff003c; border: 1px solid #ff003c;">[BLOCKED]</div>` : '';
                let svcResTag = dv.svc_resolved ? `<div class="meta-tag" style="color:#5cd65c;">[SVC RESOLVED]</div>` : '';
                
let alertTag = isAlert ? `<span class="alert-badge">PROXIMITY</span>` : '';

                let intelHTML = '';
                if (dv.intel && dv.intel.length > 0) {
                    dv.intel.forEach(tag => {
                        intelHTML += `<div class="meta-tag" style="background:var(--accent); color:white; font-weight:bold; border:1px solid white; box-shadow: 0 0 8px rgba(255,0,60,0.6);">🚨 ${tag}</div>`;
                    });
                }

                h += `<tr class="${rowClass}" data-mac="${dv.mac}">
                    <td>
                        <b style="color:white; font-size:1.15rem;">${iconTag} ${dv.name}</b> ${alertTag}
                        <span class="mac-label">${dv.mac}</span>
                        <small style="color:var(--sub); display:block; margin-bottom: 8px; font-size:0.9rem;">${dv.vendor}</small>
                        
                        ${intelHTML}
                        
                        ${typeTag} ${irkTag} ${aliasTag} ${appTag} ${classTag} ${uuidTag} ${mfgTag} ${svcTag} ${svcDataTag} ${txTag} ${pairedTag} ${connTag} ${trustTag} ${modTag} ${legTag} ${blockTag} ${svcResTag}
                    </td>
                    <td>
                        <span style="font-family:monospace; font-weight:bold; font-size:1.25rem;">${dv.rssi}</span><br>
                        <small class="${vClass}" style="font-size:1rem;">${dv.velocity > 0 ? '▲' : '▼'} ${Math.abs(dv.velocity)}</small>
                    </td>
                    <td><b style="font-size:1.25rem; color:${isAlert ? 'var(--alert)' : 'white'};">${dv.distance}m</b></td>
                </tr>`;
            });
            tbody.innerHTML = h;
        }

        function updateHUD() {
            const tNode = document.getElementById('trend-container');
            const hNode = document.getElementById('hud');
            
            if(currentTarget !== "NONE") {
                const t = globalData.find(x => x.mac === currentTarget);
                if(t) {
                    hNode.style.display = 'block'; tNode.style.display = 'flex';
                    document.getElementById('drop-target').style.display = 'block';
                    document.getElementById('hud-name').innerText = t.name;
                    document.getElementById('hud-dist').innerText = t.distance + "m";
                    document.getElementById('hud-meta').innerText = `${t.mac} | RSSI: ${t.rssi} | VEL: ${t.velocity}`;
                    
                    // --- NEW INTERROGATION UI LOGIC ---
                    const gattBox = document.getElementById('hud-gatt');
                    if (t.gatt_data && t.gatt_data.length > 0) {
                        gattBox.style.display = 'block';
                        gattBox.innerHTML = t.gatt_data.join("<br>");
                    } else {
                        gattBox.style.display = 'none';
                    }

                    const btnInt = document.getElementById('btn-interrogate');
                    btnInt.onclick = async () => {
                        btnInt.innerText = "⚡ CONNECTING...";
                        await fetch('/api/interrogate', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({mac: t.mac})
                        });
                        setTimeout(() => { btnInt.innerText = "⚡ DEEP INTERROGATE"; }, 4000);
                    };
                    // -----------------------------------

                    const times = t.history.map(x => new Date(x.t));
                    const rssis = t.history.map(x => x.r);
                    
                    const minRssi = Math.min(...rssis);
                    const maxRssi = Math.max(...rssis);
                    
                    document.getElementById('stat-min').innerText = minRssi + " dBm";
                    document.getElementById('stat-max').innerText = maxRssi + " dBm";
                    document.getElementById('stat-last').innerText = rssis[rssis.length - 1] + " dBm";

                    Plotly.react('trend-box', [{ x: times, y: rssis, type: 'scatter', mode: 'lines', line: {color: '#5cd65c', width: 2, shape: 'spline'} }], 
                    { 
                        margin: {t: 10, b: 25, l: 35, r: 15}, 
                        paper_bgcolor: 'transparent', 
                        plot_bgcolor: 'transparent', 
                        font: {color: '#8b949e', size: 10}, 
                        yaxis: {gridcolor: '#1a202a', zeroline: false, range: [minRssi - 2, maxRssi + 2]} 
                    }, {displayModeBar: false});
                } else { hNode.style.display = 'none'; tNode.style.display = 'none'; }
            } else { hNode.style.display = 'none'; tNode.style.display = 'none'; document.getElementById('drop-target').style.display = 'none'; }
        }

        function updateRadar() {
            let devs = getFilteredDevs();
            const maxDist = devs.length ? Math.max(...devs.map(x=>x.distance)) : 0;
            let maxR = Math.max(20, Math.min(60, maxDist + 5));
            
            // PERMANENT GHOST TRACE: Forces Plotly to maintain polar circle even if search is empty
            let traces = [{ 
                type: 'scatterpolar', mode: 'lines', r: [maxR, maxR, maxR, maxR, maxR], theta: [0, 90, 180, 270, 360], 
                line: { color: 'transparent' }, hoverinfo: 'none', showlegend: false 
            }];
            
            devs.forEach(dv => {
                const isT = dv.mac === currentTarget;
                const isH = dv.mac === hoveredMac && !isT;
                const isAlert = dv.distance <= alertThreshold;
                const ageRatio = Math.max(0.1, 1 - (Date.now() / 1000 - dv.lastSeen)/30);
                
                let size = 12; let opacity = ageRatio; let color = getGroupColor(dv); let outline = { color: 'transparent', width: 0 };
                
                if (isT) { size = 28; opacity = 1.0; color = '#ff003c'; outline = { color: 'white', width: 2 }; } 
                else if (isH) { size = 20; opacity = 1.0; outline = { color: '#5cd65c', width: 2 }; } 
                else if (currentTarget !== "NONE") { opacity = 0.15; }

                if (isAlert && !isT && !isH) { outline = { color: '#d60032', width: 2 }; opacity = 1.0; }

                traces.push({
                    type: 'scatterpolar', mode: 'markers', r: [dv.distance], theta: [getAngle(dv.mac)], customdata: [dv.mac], 
                    marker: { size: size, symbol: isT ? 'diamond' : 'circle', color: color, opacity: opacity, line: outline },
                    name: dv.name,
                    hovertemplate: `<b>${dv.name}</b><br>${dv.vendor}<br>${dv.mac}<br>RSSI: ${dv.rssi} dBm<br>Dist: ${dv.distance}m<extra></extra>`
                });
            });

            Plotly.react('radar-ui', traces, {
                polar: { bgcolor: 'transparent', radialaxis: { range: [0, maxR], gridcolor: '#242b38', color: '#8b949e', ticksuffix: 'm', nticks: 5, angle: 45 }, angularaxis: { gridcolor: '#242b38', color: '#8b949e', rotation: 90, direction: "clockwise", tickmode: 'array', tickvals: [0, 90, 180, 270], ticktext: ['N', 'E', 'S', 'W'] } },
                margin: {t:30, b:30, l:30, r:30}, paper_bgcolor: 'transparent', showlegend: false, hoverlabel: { bgcolor: '#161b22', bordercolor: '#30363d', font: {color: 'white'} }
            }, {displayModeBar: false, responsive: true});
        }

        function updateUI() { updateTable(); updateHUD(); updateRadar(); }

        async function fetchLoop() {
            try {
                const r = await fetch('/api/data');
                const d = await r.json();
                
                document.getElementById('sys-status').innerText = d.status;

                // --- ADDED: Make APPLY button morph during Replay ---
                const btn = document.getElementById('btn-apply-cfg');
                if (d.status.includes("REPLAYING")) {
                    btn.innerText = "▶️ RESUME LIVE SCAN";
                    btn.style.background = "#5cd65c";
                    btn.style.color = "#0b0e14";
                } else if (btn.innerText.includes("RESUME")) {
                    btn.innerText = "APPLY";
                    btn.style.background = "#1f6feb";
                    btn.style.color = "white";
                }
                // ----------------------------------------------------

                if(!configLoaded) {
                    document.getElementById('cfg-adapters').value = d.config.adapters;
                    document.getElementById('cfg-thresh').value = d.config.alertThreshold;
                    // document.getElementById('cfg-active-scan').checked = d.config.activeScan;
                    document.getElementById('cfg-thresh-val').innerText = parseFloat(d.config.alertThreshold).toFixed(1);
                    document.getElementById('cfg-engine').value = d.config.engine;
                    alertThreshold = d.config.alertThreshold;
                    configLoaded = true;
                }
                globalData = Object.values(d.devices);
                updateUI();
            } catch(e) { console.error(e); }
        }
        setInterval(fetchLoop, 1000);
    </script>
</body>
</html>
"""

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
    print(f"📡 SIGNAL TACTICS WLANPi - Saving all to JSONL")
    print(f"Access Radar: http://0.0.0.0:8080")
    print(f"====================================\n")
    
    await site.start()
    while True: await asyncio.sleep(3600)


if __name__ == '__main__':
    try: asyncio.run(main())
    except KeyboardInterrupt: sys.exit(0)

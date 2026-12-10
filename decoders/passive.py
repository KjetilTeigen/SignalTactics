"""
SignalTactics - passive device decoding: every decoder for what devices
broadcast lives in this one file.

  1. decode()             built-in identification (Apple, LG, Samsung, Sony,
                          Meta, Google, Aruba, Classic/BlueZ properties, ...)
  2. COMMUNITY DECODERS   at the bottom: small drop-in decoders contributed by
                          the community, each credited in its docstring.

Active decoding (what you read after connecting over GATT) lives in BT_GATT.py.
signaltactics.py handles the radio and the UI; this module turns a raw
advertisement into an identity and a state: type, icon, class and tags.
"""
import re
import time

from st_config import MFG_DICT, COMMON_UUIDS, APPEARANCE_DICT
from st_vendor import get_vendor
from st_utils import parse_cod, parse_uuids
from st_classic import classic_type
from . import registry as decoder_registry
from .registry import passive_decoder, mfg_payload, service_uuids

# Per-address memory the decoders need between packets (e.g. when a Samsung TV
# last showed "screen on"). Kept here, never in the scanner's device table:
# writing a partial record into that table makes the scanner think the device
# already exists and skip building it, which breaks every later packet.
_LAST_ACTIVE = {}
_LAST_ACTIVE_MAX = 5000


# Vendor 128-bit service UUID the Hamina Clip advertises (see rule 5 in decode()).
HAMINA_CLIP_UUID = "a4bcfea8-e582-47ec-a8a8-90a3683f0d49"


def decode(device, adv, addr, shared_devices):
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
                
                #META QUEST DECODER
                if comp_id == "058E": 
                    detected_type = "Meta / Oculus Quest"
                    try:
                        # Convert Hex to ASCII to get the Serial Number
                        sn = bytes.fromhex(hex_val).decode('utf-8', errors='ignore').strip()
                        if sn.isalnum() and len(sn) > 5:
                            intel_tags.append(f"SN: {sn}")
                    except: pass
                    
                #SAMSUNG TV DECODER (POWER STATE TRACKER)
                elif comp_id == "0075": 
                    if hex_val.startswith("4204"): 
                        detected_type = "Samsung SmartTV"
                        
                        # Extract the embedded secondary MAC address
                        if len(hex_val) >= 22:
                            mac_embed = f"{hex_val[10:12]}:{hex_val[12:14]}:{hex_val[14:16]}:{hex_val[16:18]}:{hex_val[18:20]}:{hex_val[20:22]}"
                            # Only some Samsung payload layouts carry an address at
                            # these bytes (the Frame's type 0x6F does not): keep it
                            # only if it is a registered Samsung address.
                            if "samsung" in get_vendor(mac_embed, "public").lower():
                                intel_tags.append(f"SEC-MAC: {mac_embed}")
                            
                        # TV Power State Extraction & Debouncing
                        if len(hex_val) >= 8:
                            state_byte = hex_val[6:8]
                            current_time = time.time()
                            
                            # 1. If we see "20", the TV is definitely ON. Record the timestamp.
                            if state_byte == "20": 
                                if len(_LAST_ACTIVE) >= _LAST_ACTIVE_MAX:
                                    _LAST_ACTIVE.clear()
                                _LAST_ACTIVE[addr] = current_time
                                intel_tags.append("STATUS: SCREEN ON / ACTIVE")
                                extra_tag = " [ACTIVE]"
                            
                            # 2. If we see "01" (Art Mode/Standby)...
                            elif state_byte == "01": 
                                # Check if the TV was just recently "Active" (within the last 2 minutes)
                                last_active = _LAST_ACTIVE.get(addr, 0)
                                
                                if (current_time - last_active) < 120:
                                    # It's multiplexing! Ignore the 01 and keep the Active tag.
                                    intel_tags.append("STATUS: SCREEN ON / ACTIVE")
                                    extra_tag = " [ACTIVE]"
                                else:
                                    # It's been 2+ minutes since a '20' pulse. It's truly in Standby.
                                    if "FRAME" in name_upper:
                                        intel_tags.append("STATUS: ART MODE / STANDBY")
                                        extra_tag = " [ART MODE]"
                                    else:
                                        intel_tags.append("STATUS: STANDBY / SCREEN OFF")
                                        extra_tag = " [STANDBY]"
                                        
                            # 3. Background Sync (usually happens when screen is off)
                            elif state_byte == "80": 
                                intel_tags.append("STATUS: IDLE / BACKGROUND")
                                extra_tag = " [IDLE]"
                                
                            else:
                                intel_tags.append(f"STATUS: UNKNOWN (0x{state_byte})")

                #SOC RADIO (SAMSUNG DEEP SLEEP CATCHER)
                elif comp_id in ["001D", "000F"]: # Qualcomm AND Broadcom
                    if hex_val == "00014C":
                        #TRUE ANTI-FLAP LOGIC
                        _known = shared_devices.get(addr, {})
                        current_intel = list(_known.get("intel", [])) + [_known.get("_state_tag", "")]
                        is_active = any("ACTIVE" in t or "ART MODE" in t for t in current_intel)
                        
                        # If the TV recently told us it is ON or in Art Mode, DROP this packet entirely.
                        if is_active:
                            continue 
                            
                        if "TV" in name_upper or "FRAME" in name_upper or "SAMSUNG" in name_upper:
                            detected_type = "Samsung SmartTV"
                            intel_tags.append("STATUS: DEEP SLEEP (SOC OFF)")
                            extra_tag = " [DEEP SLEEP]"
                        else:
                            detected_type = "SmartTV Radio (Deep Sleep)"
                            intel_tags.append("STATUS: DEEP SLEEP (SOC OFF)")
                            extra_tag = " [DEEP SLEEP]"

                #LG TV DECODER
                elif comp_id == "00C4": 
                    detected_type = "LG Smart TV"
                    # Extract the raw byte array (e.g., b'\x1f4\x15\x13\x17\xfd\x80')
                    if len(v) >= 5:
                        # Isolate the state signature (Indices 2, 3, and 4)
                        state_signature = v[2:5].hex().upper()
                        
                        # Check for presence of A/V services to distinguish Standby modes
                        has_av_services = len(adv.service_uuids) > 2 if adv.service_uuids else False
                        
                        if state_signature == "151317":
                            intel_tags.append("POWER: ON")
                            extra_tag = " [POWER: ON]"
                        elif state_signature == "141216" and has_av_services:
                            intel_tags.append("POWER: STANDBY (Ready)")
                            extra_tag = " [POWER: STANDBY (Ready)]"
                        elif state_signature == "141216" and not has_av_services:
                            intel_tags.append("POWER: DEEP STANDBY")
                            extra_tag = " [POWER: DEEP STANDBY]"
                        else:
                            extra_tag = f" [STATE: {state_signature}]"

                #ANDROID TV (TELIA / ALTIBOX / GOOGLE CAST) DECODER
                elif comp_id in ["00E0", "01A6"]:
                    # Check if the name matches known Android TV hardware
                    if any(keyword in name_upper for keyword in ["TV", "BOX", "ALTIBOX", "TELIA", "CHROMECAST"]):
                        detected_type = "Android TV / Set-Top Box"
                        icon = "video-display"
                        intel_tags.append("STATUS: AWAKE / CAST READY")
                        extra_tag = " [AWAKE]"
                        # Note: When Android TV boxes sleep, they usually stop broadcasting this entirely.
                
                #APPLE DECODER (STRICT TX POWER & HARDWARE CLASS ID)
                elif comp_id == "004C": 
                    if hex_val.startswith("0215") and len(hex_val) >= 44: 
                        detected_type = "iBeacon"
                        
                    # 0x09 = AirPlay Target (0x05 is AirDrop); details in apple_continuity
                    elif hex_val.startswith("09"):
                        intel_tags.append("ACTIVE: AIRPLAY TARGET")
                        detected_type = "AirPlay Target"
                    elif hex_val.startswith("05"):
                        intel_tags.append("ACTIVE: AIRDROP")
                        detected_type = "Apple AirDrop"

                    # 0x0C = Handoff / Universal Clipboard (0x0F Nearby Action is
                    # labelled by the apple_continuity community decoder)
                    elif hex_val.startswith("0C"):
                        intel_tags.append("ACTIVE: HANDOFF")
                        
                        # v[0]=Type, v[1]=Length. The Device Class is in v[2] or v[3]
                        if len(v) >= 4:
                            class_candidates = [v[2], v[3]]
                            
                            if 0x02 in class_candidates:
                                detected_type = "Apple iPhone"
                                icon = "phone"
                            elif 0x03 in class_candidates:
                                detected_type = "Apple iPad"
                                icon = "phone"
                            elif 0x01 in class_candidates or 0x09 in class_candidates:
                                detected_type = "Apple Mac"
                                icon = "computer"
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
                                icon = ""
                                wrist_byte = v[3]
                                if wrist_byte & 0x80:
                                    intel_tags.append("STATUS: ON WRIST / UNLOCKED")
                                    extra_tag = " [ACTIVE]"
                                else:
                                    intel_tags.append("STATUS: OFF WRIST / LOCKED")
                                    extra_tag = " [STANDBY]"
                            else:
                                intel_tags.append("ACTIVE: DEVICE PROXY")
                                detected_type = "Apple Device"
                                
                        else:
                            intel_tags.append("ACTIVE: NEARBY INFO")
                            detected_type = "Apple Device"
                            
                    # 0x12 = Find My. Length 0x19 is the separated / offline form with
                    # the public key. The 2-byte form carries a status byte and a value
                    # that is only ever 0-3: the key-overflow bits (the long form has the
                    # same 2-bit field), not a device class. A test iPhone sent 0x03,
                    # which the old decoder called "iPad", so no device type is claimed.
                    elif hex_val.startswith("12"):
                        if len(v) >= 2 and v[1] == 0x19:
                            intel_tags.append("ACTIVE: FINDMY OFFLINE BEACON")
                            detected_type = "Apple FindMy Device"
                            icon = "network-wireless"
                        else:
                            intel_tags.append("ACTIVE: FINDMY")
                            detected_type = "Apple Find My Device"
                    # --- APPLE FALLBACKS ---
                    # 0x0F is Nearby Action (furiousMAC); its action type is
                    # decoded in apple_continuity. 0x16 is undocumented and is
                    # left to the TLV parser's "TYPE 0x16 (UNDOCUMENTED)".
                    elif hex_val.startswith("0F"):
                        intel_tags.append("ACTIVE: NEARBY ACTION"); detected_type = "Apple Device"
                    elif not detected_type: 
                        detected_type = "Apple Device"



                #ARUBA ENTERPRISE DECODER (100% VERIFIED)
                elif comp_id == "011B": 
                    detected_type = "Aruba Infrastructure"
                    if hex_val.startswith("0A"):
                        intel_tags.append("OS: ARUBAOS 10 (AOS10)")
                        if len(hex_val) == 34:
                            detected_type = "Aruba AP-735 (Wi-Fi 7)"
                            intel_tags.append("HW: WI-FI 7 (700-SERIES)")
                        if len(v) >= 17:
                            suffix = v[15:17].decode('ascii', errors='ignore')
                            if not suffix.isalnum(): suffix = v[15:17].hex().upper()
                            intel_tags.append(f"AP-SUFFIX: {suffix}")

                
                #MICROSOFT DECODER
                elif comp_id == "0006": 
                    if hex_val.startswith("0401"): detected_type = "Microsoft/Jabra Accessory"
                    elif hex_val.startswith("03"): detected_type = "Windows PC / Device"

                #ARUBA ENTERPRISE DECODER
                elif comp_id == "011B": 
                    detected_type = "Aruba Infrastructure"
                    
                    # 0x0A = Aruba OS 10 (AOS10) Management Beacon
                    if hex_val.startswith("0A"):
                        intel_tags.append("OS: ARUBAOS 10 (AOS10)")
                        
                        # Signature check: 17 bytes (34 hex chars) = Wi-Fi 7 / 700-Series
                        if len(hex_val) == 34:
                            detected_type = "AP-735"
                            intel_tags.append("HW: WI-FI 7 (700-SERIES)")
                        else:
                            detected_type = "Aruba Access Point"

                        # ID Extraction: Last 2 bytes are the Radio Suffix (e.g., 'qE')
                        if len(v) >= 17:
                            suffix = v[15:17].decode('ascii', errors='ignore')
                            if not suffix.isalnum(): suffix = v[15:17].hex().upper()
                            intel_tags.append(f"AP-SUFFIX: {suffix}")

                        # Operational State (Byte 9)
                        if len(v) >= 10:
                            if v[9] == 0x82: intel_tags.append("MGMT: CONSOLE ACTIVE")
                            elif v[9] == 0x02: intel_tags.append("MGMT: PRODUCTION")

                #/SONY DECODER
                elif comp_id == "012D": 
                    # Grab a temporary name to check product lines
                    temp_name = str(device.name or adv.local_name or "").upper()
                    
                    if "WH-" in temp_name or "WF-" in temp_name or "MDR-" in temp_name or "INZONE" in temp_name or "SRS-" in temp_name:
                        detected_type = "Sony Audio Device"
                        intel_tags.append("SONY AUDIO")
                        # 040001 is standard standby/beaconing for Sony audio
                        if hex_val.startswith("040001"): extra_tag = " [BEACONING]"
                            
                    elif "TV" in temp_name or "BRAVIA" in temp_name:
                        detected_type = "Sony Smart TV"
                        intel_tags.append("SONY TV")

                    elif len(v) >= 20 and v[:3] == b"\x02\x00\x01":
                        # PlayStation: 26-byte payload starting 02 00 01, sent
                        # while a DualSense was in use with a PS5 (marked
                        # recording). Whether the console or the controller
                        # sends it is not yet pinned down. The payload stayed
                        # byte-identical across an address change.
                        detected_type = "Sony PlayStation (PS5 / DualSense)"
                        intel_tags.append(f"PLAYSTATION RAW: HDR {v[:4].hex().upper()} LEN {len(v)}")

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
            
            #META QUEST STATE TRACKER
            if "FEB8" in svc_data_hex:
                if "2301" in svc_data_hex: intel_tags.append("STATUS: OFF FACE / ASLEEP")
                elif "2300" in svc_data_hex or "2302" in svc_data_hex: intel_tags.append("STATUS: IN USE / ACTIVE")
            
            #SONY / FAST PAIR TRACKER
            if "FE26" in svc_data_hex or "FE2C" in svc_data_hex:
                if not detected_type: detected_type = "Google Fast Pair Device"
                
                if "Sony" in vendor_name or "LE_WH" in best_name:
                    detected_type = "Sony Audio Device"
                    intel_tags.append("FAST PAIR ACTIVE")
                    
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
    # Only a name the device itself advertised counts here: the scanner's own
    # labels ("AirPlay Target") must not feed the TV and box rules below.
    _known = shared_devices.get(addr, {})
    known_name = _known.get("name", "") if _known.get("named") else ""
    best_name = device.name or adv.local_name or known_name
    name_upper = best_name.upper()
    
    # 0. ABSOLUTE APPLE HARDWARE OVERRIDE (Must be checked first)
    if "v004C" in modalias:
        if "p7808" in modalias or "p7807" in modalias:
            if ble_class == "Phone" or icon == "phone":
                detected_type = "Apple iPhone"
                icon = "phone"
                #NEW FORENSIC RULE: iAP2 / CarPlay Signature
                if "deca-fade-deca-deafdecacafe" in str(combined_uuids).lower():
                    if "CAPABILITY: CARPLAY / iAP2 READY" not in intel_tags:
                        intel_tags.append("CAPABILITY: CARPLAY / iAP2 READY")
            else:
                detected_type = "Apple Mac"
                icon = "computer"
                if "HW: MACBOOK PRO (VERIFIED)" not in intel_tags:
                    intel_tags.append("HW: MACBOOK PRO (VERIFIED)")
        else:
            detected_type = "Apple Mac/Device"
            icon = "computer"
            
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
            icon = "computer"
            if "OS: WINDOWS (DESKTOP)" not in intel_tags: intel_tags.append("OS: WINDOWS (DESKTOP)")
        elif "-LAPTOP" in name_upper or name_upper.startswith("LAPTOP-"):
            detected_type = "Windows Laptop"
            icon = "computer"
            if "OS: WINDOWS (LAPTOP)" not in intel_tags: intel_tags.append("OS: WINDOWS (LAPTOP)")
        else:
            detected_type = "Computer / Workstation"
            
    # 3. Force TVs, WebOS, Frames, and Telia Boxes
    elif "TV" in name_upper or "FRAME" in name_upper or "WEBOS" in name_upper or "TELIA" in name_upper or "BOX" in name_upper:
        ble_class = ble_class if ble_class else "Set-Top Box / TV"
        icon = "video-display" # Forces theemoji
        if not detected_type:
            detected_type = "Smart TV / STB"
            
    # 4. Samsung SmartThings (Usually TVs or Soundbars)
    elif "SMARTTHINGS" in name_upper:
        ble_class = "Smart Home Device"
        icon = "video-display" # Forces theemoji
        if not detected_type:
            detected_type = "Samsung SmartThings"

    # 5. Hamina Clip Wi-Fi survey device (u-blox BLE module). It advertises as
    #    "Hamina Tusk" with a vendor 128-bit service UUID; its GAP name is the
    #    serial, e.g. "Clip-00028".
    elif ("HAMINA" in name_upper or "TUSK" in name_upper
          or re.match(r"^CLIP-\d{3,}$", name_upper)
          or HAMINA_CLIP_UUID in str(combined_uuids).lower()):
        detected_type = "Hamina Clip (Wi-Fi Survey Device)"
        ble_class = ble_class or "Wi-Fi Survey Tool"
        icon = "network-wireless"
        intel_tags.append("WI-FI SURVEY: HAMINA CLIP")
        if re.match(r"^CLIP-\d{3,}$", name_upper):
            intel_tags.append(f"SERIAL: {name_upper.title()}")

    # 6. Catch Flipper Zero (Name or RPC Service)
    elif "FLIPPER" in name_upper:
        detected_type = "Flipper Zero"
        icon = "network-wireless"
        intel_tags.append("MULTI-TOOL: FLIPPER ZERO")

    # 7.TRACTIVE GPS PET TRACKER DECODER
    elif "20130001-0719-4b6e-be5d-158ab92fa5a4" in str(combined_uuids).lower():
        detected_type = "Tractive GPS Pet Tracker"
        icon = "wearable" 
        intel_tags.append("ACTIVE: TRACTIVE PET COLLAR")
        
        # The broadcast name is usually the unique device ID
        if len(name_upper) == 8 and name_upper.isalnum():
            intel_tags.append(f"TRACKER ID: {name_upper}")
            
        # Parse the FFFF MAC leak
        if adv.manufacturer_data and 65535 in adv.manufacturer_data:
            try:
                raw_mac = adv.manufacturer_data[65535].hex().upper()
                if len(raw_mac) == 12:
                    intel_tags.append(f"BEACON MAC: {raw_mac[:2]}:{raw_mac[2:4]}:{raw_mac[4:6]}:{raw_mac[6:8]}:{raw_mac[8:10]}:{raw_mac[10:12]}")
            except: pass

    # 8. BLUETOOTH CLASSIC / ANDROID PROFILE HEURISTICS ---
    # Fetch the UUIDs safely directly from dbus_props first
    dbus_uuids_str = str(dbus_props.get("UUIDs", [])).lower()
    
    if ble_class == "Phone" or icon == "phone" or "android" in vendor_name.lower():
        # Check for Personal Area Network / Bluetooth Tethering
        if "00001116" in dbus_uuids_str or "00001115" in dbus_uuids_str:
            intel_tags.append("CAPABILITY: BLUETOOTH TETHERING / PAN")
            
        # Check for Smartwatch / Car Sync Protocols
        if "0000112f" in dbus_uuids_str or "00001132" in dbus_uuids_str:
            intel_tags.append("SYNC: PHONEBOOK / SMS ACCESS ACTIVE")
            
        # Check for Discoverable / Public exposure
        if addr_type == "public" and "private" not in vendor_name.lower():
            intel_tags.append("STATE: DISCOVERABLE / PUBLIC MAC")

    # 9. CLASS OF DEVICE (CoD) DECODER ---
    device_class = dbus_props.get("Class")
    if device_class:
        # A Class of Device only exists on the Classic (BR/EDR) side: label it the
        # same way the macOS / Windows inquiry does (st_classic.classic_type).
        intel_tags.append("BT CLASSIC")
        _cl_label, _cl_icon, _ = classic_type(device_class)
        if not detected_type and _cl_label:
            detected_type = f"Classic {_cl_label}"
        if not icon and _cl_icon:
            icon = _cl_icon

        # Convert decimal class to Hex (e.g., 5898764 -> 0x5A020C)
        hex_class = f"0x{device_class:06X}"
        
        # Extract the Major Service Class (Bits 13-23)
        service_class = (device_class >> 13) & 0x7FF
        
        capabilities = []
        if service_class & (1 << 4): capabilities.append("Networking")
        
        #LAZY FIRMWARE FILTER: Android TV boxes falsely claim smartphone features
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
            intel_tags.append(f"HARDWARE: {cap_string}")
    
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
            "uuid_names": uuid_names, "service_uuids": combined_uuids,
            # BlueZ keeps every UUID a device has ever sent in its D-Bus
            # "UUIDs" property (and Bleak passes that list as the packet's
            # UUIDs), so on the BlueZ path a UUID may be old. GHOST and macOS
            # deliver the UUIDs of this one packet.
            "uuids_cached": "Adapter" in dbus_props,
            "service_count": services_count,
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


    return {
        "best_name": best_name, "name_upper": name_upper, "vendor_name": vendor_name,
        "detected_type": detected_type, "icon": icon, "intel_tags": intel_tags,
        "mfg_hex": mfg_hex, "svc_data_hex": svc_data_hex, "services_count": services_count,
        "addr_type": addr_type, "resolved": resolved, "paired": paired, "connected": connected,
        "trusted": trusted, "blocked": blocked, "svc_resolved": svc_resolved,
        "modalias": modalias, "alias": alias, "legacy_pairing": legacy_pairing,
        "ble_class": ble_class, "uuid_names": uuid_names, "appearance_str": appearance_str,
        "dbus_props": dbus_props,
    }


def safe_decode(device, adv, addr, shared_devices):
    """decode() wrapped so a decoder bug can never crash the scanner."""
    try:
        return decode(device, adv, addr, shared_devices)
    except Exception:
        bn = (getattr(device, "name", None) or getattr(adv, "local_name", None) or "")
        return {
            "best_name": bn, "name_upper": bn.upper(), "vendor_name": "Unknown / Unregistered",
            "detected_type": "", "icon": "", "intel_tags": [], "mfg_hex": "", "svc_data_hex": "",
            "services_count": 0, "addr_type": "N/A", "resolved": False, "paired": False,
            "connected": False, "trusted": False, "blocked": False, "svc_resolved": False,
            "modalias": "", "alias": "", "legacy_pairing": False, "ble_class": "",
            "uuid_names": "", "appearance_str": "", "dbus_props": {},
        }

# =============================================================================
# COMMUNITY DECODERS
# =============================================================================
# This is where the library grows, and where your pull request goes.
#
# Two ways to add one:
#   1. brand("CID", "Label", "icon", "TAG")  a plain company ID -> name + icon.
#   2. A function tagged @passive_decoder(company_id="CID") when you need logic:
#      read the payload with mfg_payload(ctx, "CID"), and report a state as a
#      POWER: / STATUS: / MGMT: tag (see docs/ADDING_DECODERS.md).
#
# Credit yourself: every decoder names who reverse-engineered it. A function
# carries "Contributed by: @your-github-handle" in its docstring; a brand() line
# ends with "# @your-github-handle". tests/test_decoder_credits.py checks both.
#
# These run after the built-in detection above and only fill detected_type and
# icon when they are still empty, so they never clobber a richer decoder.
# Keep them pure: read ctx, write ctx, no I/O. Add new ones in the matching
# group below, one decoder per pull request keeps reviews and merges easy.
#
# Initial set contributed by: @KjetilTeigen (Kjetil Teigen Hansen, TeigenRF)

def brand(company_id, label, icon, tag):
    """Register a simple company-ID decoder: label + icon + one intel tag."""
    @passive_decoder(company_id=company_id, name=label)
    def _fn(ctx, _l=label, _i=icon, _t=tag):
        ctx["detected_type"] = ctx.get("detected_type") or _l
        ctx["icon"] = ctx.get("icon") or _i
        ctx["intel"].append(_t)
    return _fn


# --- Explicit decoders (with logic) ---

@passive_decoder(company_id="0499", name="Ruuvi")
def ruuvi_tag(ctx):
    """Ruuvi environmental tags advertise under company ID 0x0499.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    ctx["detected_type"] = ctx.get("detected_type") or "Ruuvi Sensor"
    ctx["icon"] = ctx.get("icon") or "network-wireless"
    ctx["intel"].append("RUUVI TAG")


@passive_decoder(company_id="0006", name="Microsoft")
def microsoft_swift_pair(ctx):
    """Microsoft (0x0006): Windows devices and Swift Pair accessory beacons.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    ctx["detected_type"] = ctx.get("detected_type") or "Microsoft Device"
    ctx["icon"] = ctx.get("icon") or "computer"
    payload = mfg_payload(ctx, "0006")
    if payload[0:2] in ("01", "02", "03"):
        ctx["intel"].append("SWIFT PAIR (pairing)")


@passive_decoder(name="Tile")
def tile_tracker(ctx):
    """Tile trackers: company ID 0x067C, or legacy service UUID 0xFEED.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    mfg = (ctx.get("mfg_hex") or "").upper()
    uuids = str(ctx.get("uuid_names") or "")
    if mfg_payload(ctx, "067C") or mfg.startswith("067C") or "Tile" in uuids:
        ctx["detected_type"] = ctx.get("detected_type") or "Tile Tracker"
        ctx["icon"] = ctx.get("icon") or "network-wireless"
        ctx["intel"].append("TILE TRACKER")


# --- Bowers & Wilkins (LE audio) -------------------------------------------

@passive_decoder(company_id="014F", name="Bowers & Wilkins")
def bowers_wilkins_le(ctx):
    """Bowers & Wilkins LE-audio headphones (advertised name e.g. LE_BWHP).

    B&W advertise under their own company ID 0x014F (B&W Group Ltd.) alongside
    a Google Fast Pair beacon, so the built-in detector labels them the
    generic "Google Fast Pair Device". Refine that to the brand, mark audio.

    Does NOT merge the rotating addresses: the advertised MAC is a Resolvable
    Private Address and rotates for privacy, so each new address is a separate
    row. Linking them needs the device IRK (bonding), out of scope for a
    passive scanner.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    current = ctx.get("detected_type") or ""
    if current in ("", "Google Fast Pair Device"):
        ctx["detected_type"] = "Bowers & Wilkins (LE)"
    ctx["icon"] = ctx.get("icon") or "audio-headset"
    ctx["ble_class"] = ctx.get("ble_class") or "Audio / Headphones"
    ctx["intel"].append("B&W GROUP (0x014F)")

# --- JBL Tune (LE audio, Airoha) -------------------------------------------

@passive_decoder(company_id="0011", name="JBL Tune (LE)")
def jbl_tune_le(ctx):
    """JBL Tune 770NC-LE and similar Airoha-based JBL headphones.

    These advertise their manufacturer block under company ID 0x0011
    (Widcomm, Inc., a legacy Broadcom-stack ID) and NOT Harman's own 0x0057,
    so match defensively: 0x0011 alone is too generic to claim, so only label
    the device when the advertised name or the 0xFDDF service data agrees.
    That keeps it from grabbing every unrelated legacy-Widcomm advertiser.

    No POWER/STATUS/MGMT state is emitted. A single advertisement cannot
    separate a rolling counter from a static flag, and the 6-byte payload
    rotates the way Fast Pair data does, so there is nothing confirmed to
    report yet. Capture with toggling and run hex_diff_analyzer.py first.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").upper()
    svc = (ctx.get("svc_data_hex") or "").upper()

    name_hit = "JBL" in name or "TUNE" in name
    fddf_hit = "FDDF" in svc
    if not (name_hit or fddf_hit):
        return  # bare 0x0011 advertiser: not this device class

    label = ctx.get("name") if name_hit else "JBL Tune series (LE)"
    ctx["detected_type"] = ctx.get("detected_type") or label
    ctx["icon"] = ctx.get("icon") or "audio-headset"
    ctx["ble_class"] = ctx.get("ble_class") or "Audio / Headphones"
    ctx["intel"].append("AIROHA LE AUDIO")
    ctx["intel"].append("MFG CID 0x0011 (Widcomm legacy, not Harman 0x0057)")

# --- Hisense TV remote (ERF-series, HID) ------------------------------------

@passive_decoder(company_id="000D", name="Hisense TV Remote")
def hisense_tv_remote(ctx):
    """Hisense Bluetooth TV remotes (ERF-series, e.g. ERF2W38).

    The remote advertises only on a key press, as an HID keyboard, under
    company ID 0x000D (Texas Instruments, the SoC vendor, not Hisense). Its
    manufacturer payload is FFFF followed by an ASCII model/firmware string
    such as "ERF2W38V1.01". 0x000D is a generic chip-vendor ID shared by many
    unrelated devices, so claim it only when the advertised name says Hisense
    or the payload carries an ERF* model string.

    No state is decoded: the remote only advertises transiently while a key is
    pressed, which is activity, not a stable power state worth reporting.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").upper()
    pay = (mfg_payload(ctx, "000D") or "").upper()

    tail = pay[4:] if pay.startswith("FFFF") else pay
    model = ""
    try:
        text = bytes.fromhex(tail).decode("ascii", "ignore")
        text = "".join(c for c in text if 32 <= ord(c) < 127).strip()
        if text.startswith("ERF"):
            model = text
    except ValueError:
        model = ""

    if "HISENSE" not in name and not model:
        return  # generic Texas Instruments device, not a Hisense remote

    ctx["detected_type"] = ctx.get("detected_type") or "Hisense TV Remote"
    ctx["icon"] = ctx.get("icon") or "video-display"
    ctx["ble_class"] = ctx.get("ble_class") or "Remote Control"
    if model:
        ctx["intel"].append("MODEL: " + model)
    ctx["intel"].append("HISENSE REMOTE (HID, wakes on keypress)")

# --- Samsung SmartThings appliance beacon (Fridge, Washer, ...) -------------

@passive_decoder(company_id="0075", name="Samsung Appliance")
def samsung_appliance(ctx):
    """Samsung home appliances (fridge, washer, ...) seen over BLE.

    Separate from the Samsung TV path, which handles the longer 0x4204 D2D
    frame. Appliances emit an 8-byte beacon: a 4-byte ASCII model code then a
    fixed 04 02 08 08 tail. The appliance kind comes from the advertised name
    (Fridge / Washer); this only adds vendor and class so they stop showing as
    generic "Bluetooth Classic". detected_type is set only when still empty, so
    it never touches the TV decoder's label. No state is decoded: the beacon is
    static across the whole capture.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    pay = (mfg_payload(ctx, "0075") or "").upper()
    if len(pay) != 16 or not pay.endswith("04020808"):
        return  # not the appliance beacon (TV/D2D frames are longer, start 42)
    ctx["detected_type"] = ctx.get("detected_type") or "Samsung Appliance"
    ctx["ble_class"] = ctx.get("ble_class") or "Appliance"
    try:
        code = bytes.fromhex(pay[:8]).decode("ascii", "ignore")
        code = "".join(c for c in code if 32 <= ord(c) < 127).strip()
        if code:
            ctx["intel"].append("SAMSUNG APPLIANCE CODE: " + code)
    except ValueError:
        pass


# --- Bose audio -------------------------------------------------------------

@passive_decoder(company_id="3300", service_uuid="FEBE", name="Bose Audio")
def bose_audio(ctx):
    """Bose audio gear (e.g. AE2 SoundLink, QuietComfort, SoundLink Flex).

    Matched on the Bose service UUID 0xFEBE (allocated to Bose Corporation).
    Company ID 0x3300 also seen on Bose gear is outside the assigned SIG range,
    so it is not trusted alone: claim only when the Bose service UUID or the
    name confirms it.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").upper()
    if "FEBE" not in service_uuids(ctx) and "BOSE" not in name:
        return  # unverified 0x3300 advertiser
    ctx["detected_type"] = ctx.get("detected_type") or "Bose Audio"
    ctx["icon"] = ctx.get("icon") or "audio-headphones"
    ctx["ble_class"] = ctx.get("ble_class") or "Audio"
    ctx["intel"].append("BOSE")


# --- Tuya smart-home device -------------------------------------------------

@passive_decoder(company_id="07D0", name="Tuya Smart Device")
def tuya_smart(ctx):
    """Tuya-based smart-home devices (plugs, sensors, bulbs).

    Identified by Tuya's 0xA201 service UUID alongside company ID 0x07D0. The
    manufacturer payload is a rolling/encrypted blob, so only identification is
    done, no state.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    uuid = (ctx.get("uuid_names") or "").upper()
    if "A201" not in uuid:
        return  # 0x07D0 without the Tuya service UUID: not confirmed Tuya
    ctx["detected_type"] = ctx.get("detected_type") or "Tuya Smart Device"
    ctx["icon"] = ctx.get("icon") or "network-wireless"
    ctx["ble_class"] = ctx.get("ble_class") or "Smart Home"
    ctx["intel"].append("TUYA (0xA201)")

# --- HP printers (company 0x0065) -------------------------------------------

@passive_decoder(company_id="0065", service_uuid="FE78", name="HP Printer")
def hp_printer(ctx):
    """HP printers and other Hewlett-Packard BLE devices (company 0x0065).

    0x0065 is HP's assigned SIG company ID, so the vendor is certain. HP
    printers also advertise the 0xFE78 service UUID; when that is present the
    device is labelled a printer, otherwise a generic HP device. Many of these
    show up as "Unknown Device" carrying only 0xFE78 (allocated to
    Hewlett-Packard Company), which this resolves even without the company ID.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    if "FE78" in service_uuids(ctx):
        ctx["detected_type"] = ctx.get("detected_type") or "HP Printer"
        ctx["ble_class"] = ctx.get("ble_class") or "Printer"
    else:
        ctx["detected_type"] = ctx.get("detected_type") or "HP Device"
    ctx["intel"].append("HP (0x0065)")


# --- Epson devices (company 0x0040) -----------------------------------------

@passive_decoder(company_id="0040", name="Epson Device")
def epson_device(ctx):
    """Seiko Epson BLE devices (company 0x0040), typically EcoTank / Expression
    printers with names like ET-xxxx, XP-xxxx or WF-xxxx.

    0x0040 is Epson's assigned SIG company ID, so the vendor is certain; the
    advertised name decides whether to call it a printer specifically. Resolves
    units that otherwise show only as "Unknown Device".

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").upper()
    is_printer = any(name.startswith(p) for p in
                     ("ET-", "XP-", "WF-", "EP-", "EW-", "EC-", "L1", "L3", "L5", "L8"))
    if is_printer:
        ctx["detected_type"] = ctx.get("detected_type") or "Epson Printer"
        ctx["ble_class"] = ctx.get("ble_class") or "Printer"
    else:
        ctx["detected_type"] = ctx.get("detected_type") or "Epson Device"
    ctx["intel"].append("EPSON (0x0040)")


# --- Nespresso Vertuo coffee machines ---------------------------------------

@passive_decoder(company_id="2502", name="Nespresso Vertuo")
def nespresso_vertuo(ctx):
    """Nespresso Vertuo coffee machines (advertised names like Vertuo_CV6).

    Company ID 0x2502 seen here is outside the assigned SIG range, so claim
    only when the advertised name confirms a Vertuo machine.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").upper()
    if "VERTUO" not in name:
        return  # unverified 0x2502 advertiser
    ctx["detected_type"] = ctx.get("detected_type") or "Nespresso Vertuo"
    ctx["ble_class"] = ctx.get("ble_class") or "Appliance"
    ctx["intel"].append("NESPRESSO VERTUO")

# --- Vehicles: CCC Digital Key ----------------------------------------------

@passive_decoder(service_uuid="FFF5", name_match=r"^CCC\d", name="Car Digital Key (CCC)")
def car_digital_key(ctx):
    """Vehicles advertising the Car Connectivity Consortium Digital Key service.

    0xFFF5 is the 16-bit UUID allocated to the Car Connectivity Consortium
    (SDO services). Some vehicles also advertise the CCC release as their name
    ("CCC3"). The payload is key material, so only the device class is decoded.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    ctx["detected_type"] = ctx.get("detected_type") or "Car (Digital Key)"
    ctx["ble_class"] = ctx.get("ble_class") or "Vehicle"
    ctx["intel"].append("CCC DIGITAL KEY")


# --- Vehicles that advertise their make in the name -------------------------

_CAR_NAMES = (
    (re.compile(r"^BYD BLE", re.I), "BYD"),
    (re.compile(r"^ZEEKR\d", re.I), "Zeekr"),
    (re.compile(r"^NIO BLE KEY", re.I), "NIO"),
    (re.compile(r"^VOLVO\d", re.I), "Volvo"),
    (re.compile(r"^EX(30|90)$", re.I), "Volvo"),
    (re.compile(r"^POLESTAR ?\d", re.I), "Polestar"),
)


@passive_decoder(name_match=r"^(BYD BLE|ZEEKR\d|NIO BLE KEY|VOLVO\d|EX(30|90)$|POLESTAR ?\d)", name="Car (by name)")
def car_by_name(ctx):
    """Cars and car keys that advertise the make in their name, e.g. "BYD BLE3",
    "Zeekr851", "NIO BLE Key 7C", "VOLVO330", "EX90" or "Polestar2". Their company IDs change from
    car to car, so the name is the stable signal.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = ctx.get("name") or ""
    for rx, make in _CAR_NAMES:
        if rx.search(name):
            ctx["detected_type"] = ctx.get("detected_type") or f"Car ({make})"
            ctx["ble_class"] = ctx.get("ble_class") or "Vehicle"
            ctx["intel"].append(f"CAR: {make.upper()}")
            return


# --- Teltonika vehicle GPS trackers -----------------------------------------

@passive_decoder(name_match=r"^FM[A-Z]\d{3}_\d+", name="Teltonika GPS")
def teltonika_gps(ctx):
    """Teltonika FM-series vehicle GPS trackers, which advertise as
    <model>_<serial>, e.g. "FMC880_9377133_LE".

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    m = re.match(r"^(FM[A-Z]\d{3})", ctx.get("name") or "", re.I)
    model = m.group(1).upper() if m else "FM"
    ctx["detected_type"] = ctx.get("detected_type") or f"Teltonika {model} Vehicle GPS"
    ctx["ble_class"] = ctx.get("ble_class") or "Vehicle"
    ctx["intel"].append(f"TELTONIKA {model}")


# --- Zaptec EV chargers -----------------------------------------------------

_ZAPTEC_LINES = {"ZCS": "Pro", "ZPR": "Pro", "ZCH": "Pro", "ZPG": "Pro",
                 "ZAP": "Go", "ZGB": "Go", "ZAG": "Go", "GPN": "Go2", "GPG": "Go2"}


@passive_decoder(name_match=r"^(ZCS|ZPR|ZCH|ZPG|ZAP|ZGB|ZAG|GPN|GPG)\d{6}\b", name="Zaptec Charger")
def zaptec_charger(ctx):
    """Zaptec EV chargers, which advertise their 9-character serial number.

    The first three characters identify the product line, as documented by
    Zaptec: ZCS, ZPR, ZCH, ZPG (Pro); ZAP, ZGB, ZAG (Go); GPN, GPG (Go2). Text
    after the serial is the station label set at installation, often a
    parking space.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").strip()
    line = _ZAPTEC_LINES.get(name[:3].upper())
    label = f"Zaptec {line} EV Charger" if line else "Zaptec EV Charger"
    ctx["detected_type"] = ctx.get("detected_type") or label
    ctx["ble_class"] = ctx.get("ble_class") or "EV Charger"
    station = name[9:].strip()
    if station:
        ctx["intel"].append(f"STATION: {station}")


# --- Philips Hue (Signify) --------------------------------------------------

@passive_decoder(service_uuid="FE0F", name="Philips Hue")
def philips_hue(ctx):
    """Philips Hue lights. 0xFE0F is allocated to Signify Netherlands B.V.
    (formerly Philips Lighting B.V.) and carries the Hue configuration service.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    ctx["detected_type"] = ctx.get("detected_type") or "Philips Hue Light"
    ctx["ble_class"] = ctx.get("ble_class") or "Lighting"
    ctx["intel"].append("SIGNIFY / HUE")


# --- Jabra (GN Netcom) ------------------------------------------------------

@passive_decoder(service_uuid="FEFF", name="Jabra (GN Netcom)")
def jabra_headset(ctx):
    """Jabra headsets and speakerphones. 0xFEFF is allocated to GN Netcom,
    Jabra's parent company.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    ctx["detected_type"] = ctx.get("detected_type") or "Jabra Headset"
    ctx["icon"] = ctx.get("icon") or "audio-headset"
    ctx["ble_class"] = ctx.get("ble_class") or "Audio"
    ctx["intel"].append("GN NETCOM / JABRA")


# --- Aqara (Lumi United) ----------------------------------------------------

@passive_decoder(company_id="0B27", service_uuid="FCB9", name="Aqara (Lumi)")
def aqara_device(ctx):
    """Aqara smart-home devices (locks, sensors, hubs). Service UUID 0xFCB9 and
    company ID 0x0B27 are allocated to Lumi United Technology Co., Ltd, the
    maker of Aqara.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    ctx["detected_type"] = ctx.get("detected_type") or "Aqara Smart Home"
    ctx["ble_class"] = ctx.get("ble_class") or "Smart Home"
    ctx["intel"].append("LUMI / AQARA")


# --- Hamina Clip (Wi-Fi survey device) -------------------------------------

@passive_decoder(service_uuid=HAMINA_CLIP_UUID.upper(), name_match=r"HAMINA|TUSK|^CLIP-\d{3,}$",
                 name="Hamina Clip")
def hamina_clip(ctx):
    """Hamina Clip Wi-Fi site-survey device. Its u-blox BLE module advertises
    as "Hamina Tusk" with service UUID A4BCFEA8-E582-47EC-A8A8-90A3683F0D49;
    the GAP Device Name read by Deep Interrogate is the serial ("Clip-00028").
    The built-in decoder labels it live; this also relabels older captures
    (which said "Hamina Wi-Fi/BLE Tool") during replay.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    if ctx.get("detected_type") in ("", None, "Hamina Wi-Fi/BLE Tool"):
        ctx["detected_type"] = "Hamina Clip (Wi-Fi Survey Device)"
    ctx["ble_class"] = ctx.get("ble_class") or "Wi-Fi Survey Tool"
    ctx["icon"] = ctx.get("icon") or "network-wireless"
    if "WI-FI SURVEY: HAMINA CLIP" not in ctx["intel"]:
        ctx["intel"].append("WI-FI SURVEY: HAMINA CLIP")
    while "HAMINA HARDWARE" in ctx["intel"]:   # old label from earlier captures
        ctx["intel"].remove("HAMINA HARDWARE")


# --- Apple Continuity (company 0x004C) --------------------------------------

from decoders import apple_continuity as _apple   # noqa: E402

_APPLE_LABELS = {   # most specific first: the first matching type sets the label
    0x09: "AirPlay Target",
    0x07: "Apple AirPods / Beats",
    0x05: "Apple AirDrop",
    0x0E: "Apple Instant Hotspot",
    0x0F: "Apple Nearby Action",
    0x0C: "Apple Device (Handoff)",
}


@passive_decoder(company_id="004C", name="Apple Continuity")
def apple_continuity(ctx):
    """Apple Continuity messages: lists every message in the advertisement
    and decodes the clear-text fields (see decoders/apple_continuity.py):
    AirPlay Target IPv4 address (+ port 7000), Nearby Action type,
    Proximity Pairing model and pod battery. Nearby Info activity codes are
    not decoded: in field captures the documented nibble does not follow
    the published table, so it needs validation on known devices first.
    Also corrects the older built-in labels that called type 0x09
    "AirDrop" (0x09 is AirPlay Target; AirDrop is 0x05).

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    msgs = _apple.tlvs(mfg_payload(ctx, "004C"))
    if not msgs:
        return
    types = [t for t, _ in msgs]
    names = [_apple.MSG_TYPES[t].upper() if t in _apple.MSG_TYPES else f"TYPE 0x{t:02X} (UNDOCUMENTED)"
             for t in types]
    ctx["intel"].append("APPLE: " + " + ".join(names))
    for t, body in msgs:
        ctx["intel"].extend(_apple.describe(t, body))
    if 0x01 in types and not ctx.get("uuids_cached"):
        # iOS only advertises an app's own 128-bit service UUID in the clear
        # while that app is in the foreground; in the background it becomes a
        # bit in the overflow area. Verified on a test iPhone (iOS 27.3.1):
        # the UUID appeared after each unlock back into the app (3 times) and
        # was gone after each lock (3 times), never while locked.
        # Needs this packet's own UUIDs: on the BlueZ path the list is a cache
        # that still holds the UUID after the app has left the screen, which
        # would read as unlocked while the phone is locked. GHOST mode works.
        vendor = sorted(u for u in service_uuids(ctx) if len(u) == 36)
        if vendor:
            app = _apple.APP_UUIDS.get(vendor[0], vendor[0])
            ctx["intel"].append(f"APP IN FOREGROUND: {app.upper()} (PHONE UNLOCKED)")
    if 0x05 not in types:
        while "ACTIVE: AIRDROP" in ctx["intel"]:
            ctx["intel"].remove("ACTIVE: AIRDROP")
    if types == [0x12] and len(msgs[0][1]) == 2:
        # Old decoder guessed iPhone/iPad/Mac/AirTag from the key bits and
        # added a "with owner" state from them; neither holds.
        while "STATUS: WITH OWNER / SAFE" in ctx["intel"]:
            ctx["intel"].remove("STATUS: WITH OWNER / SAFE")
        if ctx.get("detected_type") in ("Apple iPhone", "Apple iPad", "Apple Mac",
                                        "Apple AirTag / Accessory", "Apple iOS/Mac Device") \
                or str(ctx.get("detected_type") or "").startswith("Apple Device (Class"):
            ctx["detected_type"] = "Apple Find My Device"
    if ctx.get("detected_type") == "Apple Device (background app advertising)":
        ctx["detected_type"] = "Apple Device"   # older label for the overflow area
    label = next((_APPLE_LABELS[t] for t in types if t in _APPLE_LABELS), None)
    if label and ctx.get("detected_type") in ("", None, "Apple AirDrop", "Apple Device",
                                              "Apple iOS/Mac Device"):
        ctx["detected_type"] = label


# --- Shared helper: service data for one 16-bit UUID --------------------------

def _svc_payload(ctx, uuid16):
    """Service-data hex (upper case) for one 16-bit UUID, or ''. Accepts keys
    written as 'FCB2', '0000FCB2' or a full 128-bit base UUID."""
    want = uuid16.upper()
    for part in (ctx.get("svc_data_hex") or "").split("|"):
        key, _, val = part.strip().partition(":")
        key = key.strip().upper().replace("0X", "")
        short = key[4:8] if len(key) >= 8 else key[-4:]
        if short == want:
            return val.strip().upper()
    return ""


def _tag(ctx, label, ble_class=None, icon=None, intel=None):
    """Fill detected_type / ble_class / icon only when still empty."""
    ctx["detected_type"] = ctx.get("detected_type") or label
    if ble_class:
        ctx["ble_class"] = ctx.get("ble_class") or ble_class
    if icon:
        ctx["icon"] = ctx.get("icon") or icon
    if intel:
        ctx["intel"].append(intel)


# --- Plejd (smart lighting mesh) --------------------------------------------

PLEJD_SERVICE_UUID = "31BA0001-6085-4726-BE45-040C957391B5"


def _rev_mac(hex12):
    """'0B0545E2E6DC' (little endian) -> 'DC:E6:E2:45:05:0B'."""
    return ":".join(hex12[i:i + 2] for i in range(10, -2, -2))


@passive_decoder(company_id="0377", service_uuid=PLEJD_SERVICE_UUID,
                 name_match=r"^P mesh$", name="Plejd")
def plejd_mesh(ctx):
    """Plejd dimmers, relays and LED drivers. Company ID 0x0377 is allocated to
    Plejd AB; nodes advertise as "P mesh" and/or the Plejd service UUID
    31BA0001-6085-4726-BE45-040C957391B5 while they relay the lighting mesh.

    Manufacturer payload, 17 bytes:
      0-3   header, not decoded (byte 3: the low 6 bits look constant within a
            mesh, the top 2 bits vary)
      4-9   the node's own Bluetooth address, little endian (matched the
            advertising address on 81 of 81 nodes in a drive capture, and
            the GAP Device Name "P mesh <ADDRESS>" read by Deep Interrogate)
      10-15 candidate mesh / installation ID: identical for all nodes of one
            installation; 81 nodes fell into 21 distinct IDs. Shown as
            "(CANDIDATE)" until checked against a second known installation.
      16    not decoded
    Unknown fields are kept verbatim in a PLEJD RAW tag. No model, dim level
    or on/off state is inferred.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").strip()
    p = mfg_payload(ctx, "0377")
    if (name.upper() != "P MESH" and not p
            and PLEJD_SERVICE_UUID not in service_uuids(ctx)):
        return
    _tag(ctx, "Plejd Lighting (mesh node)", "Lighting", intel="PLEJD MESH")
    if len(p) != 34:
        return
    node = _rev_mac(p[8:20])
    ctx["intel"].append(f"NODE MAC: {node}")
    addr = (ctx.get("addr") or "").upper()
    if addr and addr != node:
        ctx["intel"].append("NODE MAC DIFFERS FROM ADDRESS")
    ctx["intel"].append(f"MESH: PLEJD {p[20:32]} (CANDIDATE)")
    ctx["intel"].append(f"PLEJD RAW: HDR {p[0:8]} B16 {p[32:34]}")


# --- Easee (EV chargers) ----------------------------------------------------

@passive_decoder(company_id="0C2E", name_match=r"^EHL?\d{6}$", name="Easee Charger")
def easee_charger(ctx):
    """Easee EV chargers. Company ID 0x0C2E is allocated to Easee AS, and the
    chargers use their serial number as Bluetooth name (EH = Easee Home,
    EHL = Charge Lite).

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").strip().upper()
    if not mfg_payload(ctx, "0C2E") and not name.startswith("EH"):
        return
    label = "Easee Charge Lite EV Charger" if name.startswith("EHL") else "Easee EV Charger"
    _tag(ctx, label, "EV Charger", intel="EASEE")
    if re.fullmatch(r"E[A-Z]{1,2}\d{6}", name):
        ctx["intel"].append(f"SERIAL: {name}")


# --- Airthings (air quality monitors) ---------------------------------------

_AIRTHINGS_MODELS = (("2900", "Wave"), ("2920", "Wave Mini"), ("2930", "Wave Plus"),
                     ("2950", "Wave Radon"), ("321", "Wave Enhance"), ("322", "Wave Enhance"))


@passive_decoder(company_id="0334", name="Airthings")
def airthings_monitor(ctx):
    """Airthings air quality monitors. Company ID 0x0334 is allocated to
    Airthings ASA. The first four payload bytes are the device serial number
    (little endian); its leading digits give the model, as printed on the
    Airthings product sheets (2900 Wave, 2920 Wave Mini, 2930 Wave Plus,
    2950 Wave Radon, 321/322 Wave Enhance).

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    p = mfg_payload(ctx, "0334")
    model = None
    if len(p) >= 8:
        try:
            serial = str(int.from_bytes(bytes.fromhex(p[:8]), "little"))
        except ValueError:
            serial = ""
        model = next((m for pre, m in _AIRTHINGS_MODELS if serial.startswith(pre)), None)
        if model:
            ctx["intel"].append(f"SERIAL: {serial}")
    label = f"Airthings {model} Air Quality Sensor" if model else "Airthings Air Quality Sensor"
    _tag(ctx, label, "Sensor", intel="AIRTHINGS")


# --- Smart locks --------------------------------------------------------------

@passive_decoder(company_id="01D1", service_uuid="FE24", name="August / Yale Lock")
def august_lock(ctx):
    """August and Yale smart locks. Company ID 0x01D1 and service UUID 0xFE24
    are both allocated to August Home Inc.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "August / Yale Smart Lock", "Smart Home", intel="AUGUST HOME")


@passive_decoder(company_id="01C8", name="Danalock")
def danalock(ctx):
    """Danalock smart locks. Company ID 0x01C8 is allocated to Poly-Control ApS,
    the company behind Danalock.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "Danalock Smart Lock", "Smart Home", intel="POLY-CONTROL / DANALOCK")


# --- Home and building --------------------------------------------------------

@passive_decoder(company_id="0014", name="Mitsubishi Electric")
def mitsubishi_electric(ctx):
    """Mitsubishi Electric devices (company ID 0x0014). The heat pump Wi-Fi
    interfaces for MELCloud advertise as "L/A_MitsubishiAdp" during setup.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = ctx.get("name") or ""
    if "MITSUBISHIADP" in name.upper().replace(" ", ""):
        _tag(ctx, "Mitsubishi Electric Heat Pump Wi-Fi Adapter", "Smart Home",
             intel="MITSUBISHI ELECTRIC / MELCLOUD")
    else:
        _tag(ctx, "Mitsubishi Electric Device", intel="MITSUBISHI ELECTRIC")


@passive_decoder(company_id="0A73", name="Innohome")
def innohome(ctx):
    """Innohome home safety devices (stove guards, alarms). Company ID 0x0A73 is
    allocated to Innohome Oy.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "Innohome Safety Device", "Smart Home", intel="INNOHOME")


@passive_decoder(company_id="06D0", name="VeSync (Etekcity)")
def vesync_device(ctx):
    """VeSync appliances from Etekcity Corporation (company ID 0x06D0), sold as
    Levoit air purifiers and humidifiers and Cosori kitchen appliances. The
    model is the Bluetooth name, e.g. "CAF-P583S-KEU".

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").strip()
    label = "Cosori Air Fryer (VeSync)" if name.upper().startswith("CAF-") else "VeSync Appliance (Levoit / Cosori)"
    _tag(ctx, label, "Appliance", intel="ETEKCITY / VESYNC")
    if name:
        ctx["intel"].append(f"MODEL: {name}")


@passive_decoder(service_uuid="FE5D", name="Grundfos")
def grundfos_pump(ctx):
    """Grundfos circulator pumps. 0xFE5D is allocated to Grundfos A/S.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "Grundfos Pump", "Appliance", intel="GRUNDFOS")


@passive_decoder(service_uuid="FD85", name="Husqvarna")
def husqvarna_device(ctx):
    """Husqvarna garden equipment such as Automower robot mowers. 0xFD85 is
    allocated to Husqvarna AB.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "Husqvarna Robot Mower / Garden", "Appliance", intel="HUSQVARNA")


_HOME_NAMES = (
    (re.compile(r"^PAX Calima", re.I), "PAX Calima Bathroom Fan", "PAX"),
    (re.compile(r"^HeruIQ", re.I), "HERU Ventilation Unit (Ostberg)", "OSTBERG / HERU IQ"),
    (re.compile(r"^Futurehome Charge", re.I), "Futurehome Charge EV Charger", "FUTUREHOME"),
    (re.compile(r"^Intellivent SKY", re.I), "Fresh Intellivent SKY Bathroom Fan", "FRESH INTELLIVENT"),
    (re.compile(r"^Nanoleaf", re.I), "Nanoleaf Smart Light", "NANOLEAF"),
)


@passive_decoder(name_match=r"^(PAX Calima|HeruIQ|Futurehome Charge|Intellivent SKY|Nanoleaf)", name="Home devices (by name)")
def home_by_name(ctx):
    """Home equipment that names itself: PAX Calima and Fresh Intellivent SKY
    bathroom fans, Ostberg HERU ventilation units (controlled by the HERU IQ
    app over Bluetooth), Futurehome Charge EV chargers and Nanoleaf lights.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = ctx.get("name") or ""
    for rx, label, tag in _HOME_NAMES:
        if rx.search(name):
            cls = ("EV Charger" if "Charger" in label
                   else "Lighting" if "Light" in label else "Appliance")
            _tag(ctx, label, cls, intel=tag)
            return


@passive_decoder(name_match=r"^(Govee|GBK|ihoment)_H\w+", name="Govee")
def govee_device(ctx):
    """Govee lights and sensors, which advertise as <brand>_<model>_<id>, e.g.
    "Govee_H6061_1A2B" or "GBK_H6110_6B3A".

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    m = re.match(r"^(?:Govee|GBK|ihoment)_(H\w+?)(?:_|$)", ctx.get("name") or "", re.I)
    if not m:
        return
    _tag(ctx, f"Govee {m.group(1).upper()} Smart Light / Sensor", "Lighting", intel="GOVEE")


# --- TV remotes ---------------------------------------------------------------

@passive_decoder(company_id="027F", service_uuid="FE0B", name="ruwido Remote")
def ruwido_remote(ctx):
    """Bluetooth TV / set-top-box remotes made by ruwido austria gmbh, which
    holds company ID 0x027F and service UUID 0xFE0B. Operators ship them with
    their TV boxes.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "ruwido TV Remote Control", "Remote Control", intel="RUWIDO")


# --- Car diagnostics ----------------------------------------------------------

@passive_decoder(name_match=r"^OBDeleven", name="OBDeleven")
def obdeleven(ctx):
    """OBDeleven car diagnostic dongles, which plug into the OBD-II port and
    advertise as "OBDeleven <generation>".

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "OBDeleven OBD-II Diagnostic Dongle", "Vehicle", intel="OBDELEVEN")


# --- Gaming and VR ----------------------------------------------------------

@passive_decoder(company_id="0553", name="Nintendo")
def nintendo_device(ctx):
    """Nintendo accessories (company ID 0x0553), e.g. "Pokemon GO Plus +".

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = ctx.get("name") or ""
    label = "Pokemon GO Plus +" if "POKEMON GO" in name.upper() else "Nintendo Device"
    _tag(ctx, label, intel="NINTENDO")


@passive_decoder(service_uuid="FEB8", name_match=r"^Quest\b", name="Meta Quest")
def meta_quest(ctx):
    """Meta Quest headsets. 0xFEB8 is allocated to Meta Platforms, Inc.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").strip()
    label = f"Meta {name}" if name.upper().startswith("QUEST") else "Meta Quest / Meta Device"
    _tag(ctx, label, "VR", intel="META")


# --- Google Nest / Chromecast -----------------------------------------------

@passive_decoder(service_uuid="FEA0", name="Google Nest / Chromecast")
def google_nest_cast(ctx):
    """Google Nest speakers and displays and Chromecast devices advertise the
    Google member UUIDs 0xFEA0 together with 0xFE9F; the name is the room
    label chosen in the Google Home app.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    uu = service_uuids(ctx)
    if "FEA0" in uu and "FE9F" in uu:
        _tag(ctx, "Google Nest / Chromecast", intel="GOOGLE HOME")


# --- Android Quick Share (Nearby) -------------------------------------------

@passive_decoder(service_uuid="FEF3", name="Quick Share (Nearby)")
def quick_share(ctx):
    """Google Nearby Connections / Quick Share: Android phones, Chromebooks and
    PCs that are visible for Quick Share advertise the Google member UUID
    0xFEF3. The service data starts with the Nearby BLE v2 advertisement
    header (google/nearby, ble_advertisement_header):
      byte 0    version (bits 7-5, 2 = v2), extended-advertisement flag
                (bit 4), number of advertisement slots (bits 3-0)
      1-10      service-ID Bloom filter (which Nearby services are offered)
      11-14     advertisement hash (hash over the offered advertisements)
      15-16     PSM (L2CAP channel), optional
    Anything after the header is the encrypted endpoint data and stays opaque.
    The advertisement hash does not change when the phone rotates its address,
    so the same phone shows the same ADV HASH under each new address.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "Quick Share Device (Android / Nearby)", intel="GOOGLE NEARBY / QUICK SHARE")
    p = _svc_payload(ctx, "FEF3")
    if len(p) < 30:
        return
    try:
        b0 = int(p[0:2], 16)
    except ValueError:
        return
    version, extended, slots = b0 >> 5, (b0 >> 4) & 1, b0 & 0x0F
    if version != 2:
        ctx["intel"].append(f"NEARBY HDR: VERSION {version} (NOT V2, NOT DECODED)")
        return
    ctx["intel"].append(f"NEARBY V2: {slots} SLOT(S)" + (", EXTENDED ADV" if extended else ""))
    ctx["intel"].append(f"NEARBY ADV HASH: {p[22:30]}")
    rest = len(p) // 2 - 17
    if rest > 0:
        ctx["intel"].append(f"NEARBY DATA: {rest} BYTES (ENCRYPTED)")


@passive_decoder(service_uuid="FCF1", name="Google 0xFCF1 (Android)")
def google_fcf1(ctx):
    """Google member UUID 0xFCF1. A Deep Interrogate of one such advertiser
    showed GAP name "Android-<n>", a 0xFCF1 GATT service holding the Fast Pair
    characteristic FE2C1237 and a 0xFEF3 (Nearby) service, i.e. an Android
    phone. The service data is a type byte (0x04 in every sample so far)
    followed by ~19 rotating bytes, not decoded. One interrogated phone does
    not make every 0xFCF1 advertiser a phone, so no device class is set.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "Android Device (Google 0xFCF1)", intel="GOOGLE 0xFCF1")
    p = _svc_payload(ctx, "FCF1")
    if len(p) >= 2:
        ctx["intel"].append(f"FCF1 TYPE: {p[:2]}")


# --- Location trackers -------------------------------------------------------

_DULT_NETWORKS = {"01": "Apple Find My", "02": "Google Find Hub"}


@passive_decoder(service_uuid="FCB2", name="Location tracker (DULT)")
def dult_tracker(ctx):
    """Location trackers that follow the IETF "Detecting Unwanted Location
    Trackers" format: service data 0xFCB2, byte 0 = network ID (0x01 Apple,
    0x02 Google), byte 1 bit 0 = near-owner (1) or separated from its owner (0).
    A separated tracker that keeps following you is what phones alert on.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    p = _svc_payload(ctx, "FCB2")
    net = _DULT_NETWORKS.get(p[:2]) if len(p) >= 2 else None
    label = f"Location Tracker ({net})" if net else "Location Tracker (DULT)"
    _tag(ctx, label, "Tracker", intel="DULT TRACKER")
    if len(p) >= 4:
        try:
            near = int(p[2:4], 16) & 1
        except ValueError:
            return
        ctx["intel"].append("STATE: NEAR OWNER" if near else "STATE: SEPARATED FROM OWNER")


@passive_decoder(service_uuid="FD5A", name="Samsung Find")
def samsung_find(ctx):
    """Samsung offline finding (SmartThings Find): Galaxy SmartTags and lost
    Galaxy devices broadcast service data 0xFD5A, allocated to Samsung
    Electronics.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    _tag(ctx, "Samsung SmartTag / SmartThings Find", "Tracker", intel="SAMSUNG FIND")


# --- Audio and cars by name -------------------------------------------------

@passive_decoder(name_match=r"^(Galaxy Buds|Jabra )", name="Audio (by name)")
def audio_by_name(ctx):
    """Earbuds and headsets that name themselves, e.g. "Galaxy Buds3 Pro" or
    "Jabra Evolve3 85" (LE Audio advertisements without a company ID).

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    name = (ctx.get("name") or "").strip()
    label = "Samsung Galaxy Buds" if name.upper().startswith("GALAXY BUDS") else "Jabra Headset"
    _tag(ctx, label, "Audio", "audio-headset", intel="MODEL: " + re.sub(r"\s*\(.*$", "", name))


@passive_decoder(service_uuid="1853", name="LE Audio")
def le_audio_device(ctx):
    """LE Audio devices advertising the Common Audio Service (0x1853), which
    Fast Pair also uses to flag LE Audio capability. Labels only when nothing
    more specific matched, and leaves hearing aids (Hearing Access Service
    0x1854) unlabelled.

    Contributed by: @KjetilTeigen (TeigenRF)
    """
    if "1854" in service_uuids(ctx):
        return
    _tag(ctx, "LE Audio Device", "Audio", "audio-headset", intel="LE AUDIO")


# --- Quick brand decoders (company ID -> label) ---

# Wearables & fitness
brand("0087", "Garmin Wearable",     "wearable", "GARMIN")  # @KjetilTeigen
brand("0157", "Amazfit / Mi Band",   "wearable", "HUAMI (Amazfit/Mi Band)")  # @KjetilTeigen
brand("006B", "Polar (fitness)",     "wearable", "POLAR")  # @KjetilTeigen
brand("009F", "Suunto Watch",        "wearable", "SUUNTO")  # @KjetilTeigen
brand("03FF", "Withings Health",     "wearable", "WITHINGS")  # @KjetilTeigen

# Audio
brand("05A7", "Sonos Speaker",       "audio-card",    "SONOS")  # @KjetilTeigen
brand("009E", "Bose Audio",          "audio-headset", "BOSE")  # @KjetilTeigen
brand("0057", "Harman / JBL Audio",  "audio-headset", "HARMAN / JBL")  # @KjetilTeigen
brand("0CC2", "Anker / soundcore",   "audio-headset", "ANKER / SOUNDCORE")  # @KjetilTeigen
brand("00CC", "Beats Audio",         "audio-headset", "BEATS")  # @KjetilTeigen
brand("065A", "Marshall Audio",      "audio-headset", "MARSHALL")  # @KjetilTeigen

# Smart home / assistants
brand("00E0", "Google / Nest",       "network-wireless", "GOOGLE FAST PAIR / NEST")  # @KjetilTeigen
brand("0171", "Amazon / Echo",       "network-wireless", "AMAZON ECHO")  # @KjetilTeigen

# Sensors & DIY
brand("038F", "Xiaomi Device",       "network-wireless", "XIAOMI")  # @KjetilTeigen
brand("02E5", "ESP32 / DIY",         "network-wireless", "ESPRESSIF (ESP32)")  # @KjetilTeigen
brand("0059", "Nordic / DIY BLE",    "network-wireless", "NORDIC")  # @KjetilTeigen
brand("0E29", "Flipper Zero",        "network-wireless", "FLIPPER ZERO")  # @KjetilTeigen

# Trackers & peripherals
brand("08C3", "Chipolo Tracker",     "network-wireless", "CHIPOLO")  # @KjetilTeigen
brand("01DA", "Logitech Device",     "input-mouse",      "LOGITECH")  # @KjetilTeigen


# --- Private drop-in decoders ------------------------------------------------
# Import any decoders/private/*.py modules so their @passive_decoder functions
# self-register, without those modules living in this public repo. Used for
# site-specific or sensitive (e.g. medical) decoders kept in a private repo.
def _load_private_decoders():
    import os
    import importlib
    pdir = os.path.join(os.path.dirname(__file__), "private")
    if not os.path.isdir(pdir):
        return
    for entry in sorted(os.listdir(pdir)):
        if entry.endswith(".py") and not entry.startswith("_"):
            try:
                importlib.import_module("decoders.private." + entry[:-3])
            except Exception:
                # A broken private module must never crash the scanner.
                pass


_load_private_decoders()

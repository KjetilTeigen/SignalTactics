"""
Modular Decoder: Smart TVs & Set-Top Boxes (STBs)
Reverse-engineered signatures for LG webOS, Samsung SmartThings, and Android/Vantiva STBs.
"""

def decode_tv_device(comp_id: str, raw_bytes: bytes, hex_val: str, service_uuids: list, best_name: str, ble_class: str, icon: str):
    """
    Analyzes TV/STB telemetry and returns a dict of overrides and intelligence tags.
    """
    result = {
        "detected_type": "",
        "intel_tags": [],
        "power_state": "",
        "ble_class": ble_class,
        "icon": icon
    }
    
    name_upper = (best_name or "").upper()
    uuids_list = service_uuids or []

    # 1. LG webOS Smart TVs (Company ID: 0x00C4 / 196)
    if comp_id == "00C4":
        result["detected_type"] = "LG Smart TV"
        result["icon"] = "video-display"
        result["ble_class"] = "Set-Top Box / TV"
        
        if len(raw_bytes) >= 5:
            # Byte 0 is a rolling counter; Bytes 2:5 hold the power/audio state signature
            state_sig = raw_bytes[2:5].hex().upper()
            has_av_services = len(uuids_list) > 2
            
            if state_sig == "151317":
                result["power_state"] = "ON 🟢"
                result["intel_tags"].append("📺 POWER: ON 🟢")
            elif state_sig == "141216":
                if has_av_services:
                    result["power_state"] = "STANDBY (Ready) 🟡"
                    result["intel_tags"].append("📺 POWER: STANDBY (Ready) 🟡")
                else:
                    result["power_state"] = "DEEP STANDBY 🔴"
                    result["intel_tags"].append("📺 POWER: DEEP STANDBY 🔴")
            else:
                result["intel_tags"].append(f"📺 STATE: {state_sig}")

    # 2. Samsung Smart TVs / Soundbars (Company ID: 0x0075 / 117)
    elif comp_id == "0075":
        if hex_val.startswith("4204"):
            result["detected_type"] = "Samsung SmartThings / TV"
            result["icon"] = "video-display"
            result["ble_class"] = "Set-Top Box / TV"
            result["intel_tags"].append("📺 SAMSUNG SMARTTHINGS")

    # 3. Android TV / Vantiva / Telia / Altibox Set-Top Boxes (Often report Class as 'Phone')
    if any(k in name_upper for k in ["TV", "FRAME", "WEBOS", "TELIA", "ALTIBOX", "BOX", "STB"]):
        if result["ble_class"] in ["", "Phone"] or result["icon"] == "phone":
            result["ble_class"] = "Set-Top Box / TV"
            result["icon"] = "video-display"
        if not result["detected_type"]:
            result["detected_type"] = "Smart TV / STB"
            
        # Check if standard A/V profiles (110A/110C) are active
        short_uuids = [str(u).split('-')[0].upper() for u in uuids_list]
        if any(u in short_uuids for u in ["0000110A", "0000110C", "110A", "110C"]):
            result["intel_tags"].append("🔊 A/V STACK ACTIVE")

    return result

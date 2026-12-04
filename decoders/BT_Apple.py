"""
Modular Decoder: Apple Continuity Protocol & Hardware Identification
Decodes BLE advertisements (0x004C) and D-Bus Modalias hardware IDs.
"""

APPLE_MODALIAS_MAP = {
    "v004Cp7808": "Apple iPhone (Verified)"
}

def decode_apple_device(comp_id: str, hex_val: str, modalias: str):
    """
    Analyzes Apple 0x004C advertisements and D-Bus Modalias strings.
    """
    result = {
        "detected_type": "",
        "intel_tags": [],
        "icon": ""
    }
    
    # 1. Manufacturer Payload Decoding (0x004C)
    if comp_id == "004C":
        if hex_val.startswith("0215") and len(hex_val) >= 44:
            uuid_raw = hex_val[4:36]
            prox_uuid = f"{uuid_raw[:8]}-{uuid_raw[8:12]}-{uuid_raw[12:16]}-{uuid_raw[16:20]}-{uuid_raw[20:]}".lower()
            major = int(hex_val[36:40], 16)
            minor = int(hex_val[40:44], 16)
            result["detected_type"] = "iBeacon"
            result["intel_tags"].append(f"📍 iBEACON (Maj:{major} Min:{minor})")
        elif hex_val.startswith("09"):
            result["detected_type"] = "Apple AirDrop"
            result["intel_tags"].append("🍎 ACTIVE: AIRDROP")
        elif hex_val.startswith("10"):
            result["detected_type"] = "Apple AirPods/Audio"
            result["intel_tags"].append("🍎 ACTIVE: AIRPODS/AUDIO")
        elif hex_val.startswith("12"):
            result["detected_type"] = "Apple iOS/Mac Device"
            result["intel_tags"].append("🍎 ACTIVE: NEARBY/CONTINUITY")
        elif hex_val.startswith("16"):
            result["detected_type"] = "Apple Nearby Device"
            result["intel_tags"].append("🍎 ACTIVE: NEARBY ACTION")
        elif hex_val.startswith("0F"):
            result["detected_type"] = "Apple FindMy Network"
            result["intel_tags"].append("🍎 ACTIVE: FINDMY NETWORK")
        else:
            result["detected_type"] = "Apple Device"

    # 2. D-Bus Kernel Modalias Bypass (Defeats custom device name masking)
    if modalias:
        for prefix, hw_label in APPLE_MODALIAS_MAP.items():
            if prefix in modalias:
                result["detected_type"] = hw_label
                result["icon"] = "phone"
                result["intel_tags"].append("📱 HARDWARE ID: iPHONE")
                break

    return result

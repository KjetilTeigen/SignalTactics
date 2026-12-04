"""
Modular Decoder: Gaming Consoles & Controllers
Decodes Sony PlayStation (0x012D) and Meta/Oculus (0x058E) BLE telemetry.
"""

def decode_gaming_device(comp_id: str, raw_bytes: bytes, hex_val: str):
    result = {
        "detected_type": "",
        "intel_tags": []
    }
    
    # Sony Corporation (0x012D / 301)
    if comp_id == "012D":
        if len(raw_bytes) > 20:
            result["detected_type"] = "Sony PS5 / DualSense"
            result["intel_tags"].append("🎮 PS5 / DUALSENSE BEACON")
        else:
            result["detected_type"] = "Sony Device"
            
    # Meta / Oculus (0x058E)
    elif comp_id == "058E":
        result["detected_type"] = "Meta / Oculus Quest"
        result["intel_tags"].append("🥽 QUEST VR HEADSET")
        
    return result

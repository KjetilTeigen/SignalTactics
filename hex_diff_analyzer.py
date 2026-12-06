import asyncio
import platform
import sys
import time
from datetime import datetime
from bleak import BleakScanner

def format_hex_diff(prev_hex, curr_hex):
    """Highlights exact byte-level changes between two hex payloads."""
    if not prev_hex:
        return f"INITIAL : {curr_hex}"
    
    # Split into 2-character byte pairs
    prev_bytes = [prev_hex[i:i+2] for i in range(0, len(prev_hex), 2)]
    curr_bytes = [curr_hex[i:i+2] for i in range(0, len(curr_hex), 2)]
    
    max_len = max(len(prev_bytes), len(curr_bytes))
    diff_display = []
    changed_indices = []
    
    for idx in range(max_len):
        p = prev_bytes[idx] if idx < len(prev_bytes) else "--"
        c = curr_bytes[idx] if idx < len(curr_bytes) else "--"
        
        if p != c:
            diff_display.append(f"[{p}->{c}]")
            changed_indices.append(f"Byte {idx}: 0x{p} -> 0x{c}")
        else:
            diff_display.append(c)
            
    return " ".join(diff_display), changed_indices

async def monitor_target(target_mac):
    target_mac = target_mac.upper()
    print(f"Starting Differential Hex Analyzer for Target: {target_mac}")
    if platform.system() == "Linux":
        print("Listening to BLE and Bluetooth Classic (BlueZ). Press Ctrl+C to stop.\n")
    else:
        print("Listening to BLE (Classic is not available to scanners here). Press Ctrl+C to stop.\n")
    
    last_mfg = {}
    last_svc_data = {}
    last_uuids = None

    def callback(device, adv):
        if device.address.upper() != target_mac:
            return
            
        now_str = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        state_changed = False
        output_lines = [f"\n[{now_str}]RSSI: {adv.rssi} dBm | Name: {device.name or 'Unknown'}"]
        
        # 1. Check Manufacturer Data Changes
        if adv.manufacturer_data:
            for comp_id, raw_bytes in adv.manufacturer_data.items():
                hex_id = f"{comp_id:04X}"
                curr_hex = raw_bytes.hex().upper()
                prev_hex = last_mfg.get(hex_id)
                
                if prev_hex != curr_hex:
                    state_changed = True
                    if prev_hex is None:
                        output_lines.append(f"MFG [0x{hex_id}] INITIAL : {' '.join([curr_hex[i:i+2] for i in range(0, len(curr_hex), 2)])}")
                    else:
                        diff_str, changes = format_hex_diff(prev_hex, curr_hex)
                        output_lines.append(f"MFG [0x{hex_id}] CHANGED : {diff_str}")
                        for c in changes:
                            output_lines.append(f"{c}")
                    last_mfg[hex_id] = curr_hex
                    
        # 2. Check Service Data Changes
        if adv.service_data:
            for uuid, raw_bytes in adv.service_data.items():
                short_u = str(uuid).split('-')[0].upper()
                curr_hex = raw_bytes.hex().upper()
                prev_hex = last_svc_data.get(short_u)
                
                if prev_hex != curr_hex:
                    state_changed = True
                    if prev_hex is None:
                        output_lines.append(f"SVC [{short_u}] INITIAL : {' '.join([curr_hex[i:i+2] for i in range(0, len(curr_hex), 2)])}")
                    else:
                        diff_str, changes = format_hex_diff(prev_hex, curr_hex)
                        output_lines.append(f"SVC [{short_u}] CHANGED : {diff_str}")
                    last_svc_data[short_u] = curr_hex

        # 3. Check Service UUID List Changes (e.g., Soft vs Deep Standby)
        nonlocal last_uuids
        curr_uuids = sorted([str(u).split('-')[0].upper() for u in (adv.service_uuids or [])])
        if last_uuids != curr_uuids:
            state_changed = True
            output_lines.append(f"UUIDs ({len(curr_uuids)}): {', '.join(curr_uuids) if curr_uuids else 'None'}")
            last_uuids = curr_uuids

        # 4. Print D-Bus Modalias / Class if newly resolved
        if isinstance(device.details, dict):
            props = device.details.get('props', device.details)
            modalias = props.get("Modalias")
            cod = props.get("Class")
            if modalias or cod:
                output_lines.append(f"Kernel Info : Modalias={modalias or 'N/A'} | Class={cod or 'N/A'}")

        if state_changed:
            print("\n".join(output_lines))

    if platform.system() == "Linux":
        scanner = BleakScanner(
            detection_callback=callback,
            bluez={
                "filters": {
                    "Transport": "auto",
                    "DuplicateData": True
                }
            }
        )
    else:
        scanner = BleakScanner(detection_callback=callback)
    
    await scanner.start()
    try:
        while True:
            await asyncio.sleep(0.5)
    except asyncio.CancelledError:
        pass
    finally:
        await scanner.stop()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 hex_diff_analyzer.py <MAC_ADDRESS>")
        sys.exit(1)
    try:
        asyncio.run(monitor_target(sys.argv[1]))
    except KeyboardInterrupt:
        print("\nAnalysis stopped.")

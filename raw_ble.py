import asyncio
import platform
import sys
from bleak import BleakScanner

async def main(target_mac=None):
    scan_time = 12.0 
    print(f"📡 Scanning for {scan_time} seconds (Interleaved: Classic BR/EDR + BLE)...")
    if target_mac:
        print(f"🎯 Filtering for Target: {target_mac}")
    
    if platform.system() == "Linux":
        scanner = BleakScanner(
            bluez={
                "filters": {
                    "Transport": "auto",
                    "DuplicateData": True
                }
            }
        )
    else:
        scanner = BleakScanner()
    
    devices = await scanner.discover(timeout=scan_time, return_adv=True)
    
    found = False
    for mac, (device, adv) in devices.items():
        if target_mac and mac.upper() != target_mac.upper():
            continue
            
        found = True
        print(f"\n{'='*75}")
        print(f"🎯 DEVICE: {device.name or 'Unknown'} [{mac}]")
        print(f"{'='*75}")
        
        print("\n[ 📻 LIVE ADVERTISEMENT DATA (Mostly BLE) ]")
        print(f"  RSSI              : {adv.rssi} dBm")
        print(f"  TX Power          : {adv.tx_power if adv.tx_power else 'N/A'}")
        
        print("  Manufacturer Data :")
        if adv.manufacturer_data:
            for company_id, data_bytes in adv.manufacturer_data.items():
                print(f"    - 0x{company_id:04X} ({company_id}) : {data_bytes.hex().upper()}")
        else:
            print("    - None")
            
        print("  Service Data      :")
        if adv.service_data:
            for uuid, data_bytes in adv.service_data.items():
                print(f"    - {uuid} : {data_bytes.hex().upper()}")
        else:
            print("    - None")
            
        print(f"  Service UUIDs     : {', '.join(adv.service_uuids) if adv.service_uuids else 'None'}")
        
        print("\n[ 🧠 RAW BLUEZ / OS CACHE (device.details) ]")
        details = device.details
        
        if isinstance(details, dict):
            props = details.get('props', details) 
            addr_type = props.get("AddressType", "N/A (Likely Classic BR/EDR)")
            print(f"  AddressType       : {addr_type}")
            print(f"  Icon / Class      : {props.get('Icon', 'N/A')} / {props.get('Class', 'N/A')}")
            print(f"  Appearance        : {props.get('Appearance', 'N/A')}")
            print(f"  Paired / Trusted  : {props.get('Paired', False)} / {props.get('Trusted', False)}")
            print(f"  Connected         : {props.get('Connected', False)}")
            print(f"  Legacy Pairing    : {props.get('LegacyPairing', False)}")
            
            print("\n  -- Complete Property Dump --")
            for key, val in props.items():
                if isinstance(val, list):
                    print(f"  {key.ljust(17)} :")
                    for item in val:
                        print(f"    - {item}")
                else:
                    print(f"  {key.ljust(17)} : {val}")
        else:
            print(f"  Raw Object: {details}")

    if not found:
        print("\n❌ Target not found in the current scan window.")

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else None
    asyncio.run(main(target))

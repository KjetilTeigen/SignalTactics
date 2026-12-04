#!/usr/bin/env python3
"""
SignalTactics BLE Deep Interrogator (Cross-Platform: Linux BlueZ & macOS CoreBluetooth)
Scans for nearby targets, connects safely without triggering OS pairing prompts,
enumerates the full GATT service/characteristic tree, decodes SIG & sensor payloads,
listens to live Notify/Indicate streams, and exports JSON signatures for library building.
"""
import asyncio
import json
import platform
import sys
from datetime import datetime
from bleak import BleakScanner, BleakClient
from bleak.exc import BleakError

from decoders.BT_GATT import decode_gatt_characteristic, DANGER_SERVICES

IS_MACOS = platform.system() == "Darwin"

def notification_handler(sender, data: bytearray):
    """Fires whenever a subscribed characteristic pushes live telemetry."""
    try:
        ascii_text = data.decode('ascii').strip('\x00').strip()
        if ascii_text.isprintable() and len(ascii_text) > 1:
            print(f"  [🔔 STREAM] {sender}: {ascii_text}")
            return
    except Exception:
        pass
    print(f"  [🔔 STREAM] {sender}: {data.hex().upper()}")

async def scan_and_select():
    print(f"📡 Sweeping the area for 5 seconds ({platform.system()})...")
    devices_dict = await BleakScanner.discover(timeout=5.0, return_adv=True)

    if not devices_dict:
        print("❌ No devices found.")
        return None

    print(f"\n{'='*70}")
    print(f"🎯 TARGETS ACQUIRED ({len(devices_dict)})")
    print(f"{'='*70}")

    devices = list(devices_dict.items())
    sorted_devices = sorted(devices, key=lambda x: x[1][1].rssi, reverse=True)

    addr_label = "UUID (macOS)" if IS_MACOS else "MAC"
    for idx, (addr, (d, adv)) in enumerate(sorted_devices):
        name = d.name or adv.local_name or "Unknown Target"
        print(f"  [{idx}] {name.ljust(28)} | {addr_label}: {addr} | RSSI: {adv.rssi} dBm")

    print(f"{'-'*70}")

    while True:
        try:
            choice = input("\n👉 Enter Target ID to Interrogate (or 'q' to quit): ")
            if choice.lower() == 'q':
                return None
            idx = int(choice)
            if 0 <= idx < len(sorted_devices):
                return sorted_devices[idx][0], sorted_devices[idx][1][0]
            print("⚠️ Invalid ID.")
        except ValueError:
            print("⚠️ Please enter a valid number.")

async def interrogate_target(target_id: str, ble_device=None, safe_mode: bool = True, wiretap_seconds: int = 10, save_profile: bool = True):
    print(f"\n🔌 Initiating connection to {target_id}...")
    if safe_mode:
        print("🛡️ Safe Mode ACTIVE: Skipping HID/restricted services to prevent OS PIN prompts.")

    notify_chars = []
    profile_dump = {
        "timestamp": datetime.now().isoformat(),
        "platform": platform.system(),
        "target_id": target_id,
        "services": []
    }

    target_arg = ble_device if ble_device is not None else target_id

    try:
        async with BleakClient(target_arg, timeout=12.0) as client:
            if not client.is_connected:
                print("❌ Connection failed. Target may reject connections or be out of range.")
                return None

            print("✅ CONNECTION ESTABLISHED. Enumerating GATT Profile...\n")

            for service in client.services:
                short_svc = service.uuid.split('-')[0].zfill(8).lower()
                if safe_mode and short_svc in DANGER_SERVICES:
                    print(f"📦 SERVICE: {service.uuid} ({service.description}) [⚠️ SKIPPED BY SAFE MODE]")
                    continue

                print(f"📦 SERVICE: {service.uuid} ({service.description})")
                svc_record = {
                    "uuid": service.uuid,
                    "description": service.description,
                    "characteristics": []
                }

                for char in service.characteristics:
                    props = ", ".join(char.properties)
                    print(f"  ├── ⚙️ CHAR: {char.uuid} [{props}]")
                    char_record = {
                        "uuid": char.uuid,
                        "properties": list(char.properties),
                        "decoded": None,
                        "raw_hex": None
                    }

                    if "read" in char.properties:
                        try:
                            await asyncio.sleep(0.05)
                            payload = await client.read_gatt_char(char.uuid)
                            res = decode_gatt_characteristic(char.uuid, bytes(payload))
                            char_record["decoded"] = res["formatted"]
                            char_record["raw_hex"] = bytes(payload).hex().upper()
                            print(f"  │   └── 🔓 DATA: {res['formatted']}")
                        except BleakError as e:
                            err_str = str(e)
                            if any(k in err_str for k in ["Access Denied", "Authentication", "Not Authorized"]):
                                print("  │   └── 🔒 DATA: [ENCRYPTED / REQUIRES PAIRING]")
                                char_record["decoded"] = "[ENCRYPTED]"
                            else:
                                print(f"  │   └── ⚠️ READ ERROR: {e}")
                        except Exception as e:
                            print(f"  │   └── ⚠️ READ ERROR: {e}")

                    if "notify" in char.properties or "indicate" in char.properties:
                        notify_chars.append(char.uuid)

                    svc_record["characteristics"].append(char_record)

                profile_dump["services"].append(svc_record)
                print("  │")

            if notify_chars and wiretap_seconds > 0:
                print(f"{'='*70}")
                print(f"🎧 STARTING WIRETAP (Listening for {wiretap_seconds} seconds...)")
                print(f"{'='*70}")

                for char_uuid in notify_chars:
                    try:
                        await client.start_notify(char_uuid, notification_handler)
                        print(f"  [+] Subscribed to stream: {char_uuid}")
                    except Exception as e:
                        print(f"  [-] Failed to subscribe to {char_uuid}: {e}")

                print("\n  ⏳ Waiting for live packets...\n")
                await asyncio.sleep(wiretap_seconds)

                for char_uuid in notify_chars:
                    try:
                        await client.stop_notify(char_uuid)
                    except Exception:
                        pass

            print(f"\n{'='*70}")
            print("🏁 INTERROGATION COMPLETE.")

            if save_profile:
                safe_name = target_id.replace(":", "_")
                filename = f"gatt_profile_{safe_name}.json"
                with open(filename, "w", encoding="utf-8") as f:
                    json.dump(profile_dump, f, indent=2)
                print(f"💾 GATT Blueprint saved to: {filename} (Feed this to AI to build new decoders!)")

            return profile_dump

    except BleakError as e:
        print(f"\n❌ BLEAK ERROR: {e}")
    except asyncio.TimeoutError:
        print("\n❌ TIMEOUT: Target did not respond to connection request.")
    except Exception as e:
        print(f"\n❌ CRITICAL FAILURE: {e}")
    return None

async def main(target_arg=None):
    if not target_arg:
        selection = await scan_and_select()
        if not selection:
            return
        target_id, ble_dev = selection
        await interrogate_target(target_id, ble_device=ble_dev, safe_mode=True)
    else:
        await interrogate_target(target_arg, safe_mode=True)

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else None
    asyncio.run(main(target))

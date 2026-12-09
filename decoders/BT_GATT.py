"""
Modular Decoder: Active GATT Characteristics & Sensor Payloads
Translates raw characteristic byte payloads (IEEE-11073, Environmental, Battery, Device Info, Nordic UART)
into human-readable tactical intelligence tags and structured values.
"""
import struct

def decode_temperature_11073(data: bytes) -> str:
    """Decodes IEEE-11073 32-bit float (Health Thermometer 0x2A1C)."""
    if len(data) < 5:
        return f"RAW: {data.hex().upper()}"
    flags = data[0]
    mantissa = int.from_bytes(data[1:4], byteorder='little', signed=True)
    exponent = int.from_bytes(data[4:5], byteorder='little', signed=True)
    temp = mantissa * (10 ** exponent)
    unit = "F" if (flags & 0x01) else "C"
    return f"{temp:.2f}°{unit}"

def decode_heart_rate(data: bytes) -> str:
    """Decodes standard Heart Rate Measurement (0x2A37)."""
    if len(data) < 2:
        return f"RAW: {data.hex().upper()}"
    flags = data[0]
    is_16bit = flags & 0x01
    hr = struct.unpack("<H", data[1:3])[0] if is_16bit else data[1]
    return f"{hr} BPM"

def decode_env_temp(data: bytes) -> str:
    """Decodes Environmental Sensing Temperature (0x2A6E, sint16, 0.01 resolution)."""
    if len(data) < 2:
        return f"RAW: {data.hex().upper()}"
    temp = struct.unpack("<h", data[:2])[0] * 0.01
    return f"{temp:.2f}°C"

def decode_env_humidity(data: bytes) -> str:
    """Decodes Environmental Sensing Humidity (0x2A6F, uint16, 0.01 resolution)."""
    if len(data) < 2:
        return f"RAW: {data.hex().upper()}"
    hum = struct.unpack("<H", data[:2])[0] * 0.01
    return f"{hum:.2f}%"

def decode_ppcp(data: bytes) -> str:
    """Decodes Peripheral Preferred Connection Parameters (0x2A04): four
    uint16 LE: min/max connection interval (1.25 ms units), peripheral
    latency (events), supervision timeout (10 ms units). 0xFFFF = no preference."""
    if len(data) < 8:
        return f"RAW: {data.hex().upper()}"
    lo, hi, lat, to = struct.unpack("<HHHH", data[:8])
    iv = lambda v: "any" if v == 0xFFFF else f"{v * 1.25:g} ms"
    tos = "any" if to == 0xFFFF else f"{to * 10} ms"
    return f"interval {iv(lo)}-{iv(hi)}, latency {lat}, timeout {tos}"


SIG_DECODERS = {
    "00002a00": ("Device Name", "utf8"),
    "00002a01": ("Appearance", "hex"),
    "00002a04": ("Preferred Conn Params", "custom", decode_ppcp),
    "00002aa6": ("Central Address Resolution", "uint8", ""),
    "00002b29": ("Client Supported Features", "hex"),
    "00002b2a": ("Database Hash", "hex"),
    "00002a19": ("Battery Level", "uint8", ""),
    "00002a23": ("System ID", "hex"),
    "00002a24": ("Model Number", "utf8"),
    "00002a25": ("Serial Number", "utf8"),
    "00002a26": ("Firmware Rev", "utf8"),
    "00002a27": ("Hardware Rev", "utf8"),
    "00002a28": ("Software Rev", "utf8"),
    "00002a29": ("Manufacturer", "utf8"),
    "00002a1c": ("Health Temp", "custom", decode_temperature_11073),
    "00002a6e": ("Environment Temp", "custom", decode_env_temp),
    "00002a6f": ("Environment Humidity", "custom", decode_env_humidity),
    "00002a37": ("Heart Rate", "custom", decode_heart_rate),
}

# Services that trigger OS PIN/pairing prompts on Linux BlueZ or macOS CoreBluetooth if read blindly
# Standard Bluetooth SIG characteristics that are public by design: the web
# UI's Deep Interrogate reads ONLY these. Reading anything else (vendor
# characteristics, e.g. a Flipper Zero's serial/RPC service) can make the
# device answer "insufficient authentication", and the operating system then
# starts pairing on its own: a pairing prompt on the host and/or the device.
SAFE_READ_UUIDS = {
    "00002a00",  # Device Name
    "00002a01",  # Appearance
    "00002a19",  # Battery Level
    "00002a23",  # System ID
    "00002a24",  # Model Number
    "00002a25",  # Serial Number
    "00002a26",  # Firmware Revision
    "00002a27",  # Hardware Revision
    "00002a28",  # Software Revision
    "00002a29",  # Manufacturer Name
    "00002a50",  # PnP ID
    "00002a04",  # Peripheral Preferred Connection Parameters (GAP)
    "00002aa6",  # Central Address Resolution (GAP)
    "00002b29",  # Client Supported Features (GATT)
    "00002b2a",  # Database Hash (GATT)
}
SIG_BASE_SUFFIX = "-0000-1000-8000-00805f9b34fb"


def is_safe_read(uuid):
    """True for a standard, public SIG characteristic (see SAFE_READ_UUIDS)."""
    u = str(uuid).lower()
    return u.endswith(SIG_BASE_SUFFIX) and u.split("-")[0].zfill(8) in SAFE_READ_UUIDS


# Names for vendor GATT services and characteristics, shown in the Deep
# Interrogate map. Labels only: these characteristics are never read.
VENDOR_GATT_NAMES = {
    # Plejd lighting mesh. Characteristic roles as used by the open-source
    # Home Assistant Plejd integration (pyplejd const.py).
    "31ba0001-6085-4726-be45-040c957391b5": "Plejd mesh service",
    "31ba0003-6085-4726-be45-040c957391b5": "Plejd light level",
    "31ba0004-6085-4726-be45-040c957391b5": "Plejd data",
    "31ba0005-6085-4726-be45-040c957391b5": "Plejd last data",
    "31ba0009-6085-4726-be45-040c957391b5": "Plejd auth",
    "31ba000a-6085-4726-be45-040c957391b5": "Plejd ping",
    # Hamina Clip Wi-Fi survey device (advertised service UUID).
    "a4bcfea8-e582-47ec-a8a8-90a3683f0d49": "Hamina Clip service",
}


def gatt_name(uuid):
    """Known vendor name for a GATT service/characteristic UUID, else ''."""
    return VENDOR_GATT_NAMES.get(str(uuid).lower(), "")


DANGER_SERVICES = [
    "00001812", # HID (Keyboards/Mice)
]

def decode_gatt_characteristic(uuid: str, raw_bytes: bytes) -> dict:
    """
    Decodes a GATT characteristic value into a structured result:
    {
        "label": str,
        "formatted": str,
        "promote_to_intel": bool
    }
    """
    if not raw_bytes:
        return {"label": "Empty", "formatted": "[EMPTY]", "promote_to_intel": False}

    short_uuid = uuid.split('-')[0].zfill(8).lower()

    if short_uuid in SIG_DECODERS:
        entry = SIG_DECODERS[short_uuid]
        name = entry[0]
        dtype = entry[1]
        extra = entry[2] if len(entry) > 2 else ""
        promote = name in ["Firmware Rev", "Battery Level", "Model Number", "Serial Number", "Hardware Rev"]

        try:
            if dtype == "utf8":
                val = raw_bytes.decode('utf-8', errors='ignore').strip('\x00').strip()
                return {"label": name, "formatted": f"{name}: {val}", "promote_to_intel": promote}
            elif dtype == "uint8":
                val = struct.unpack("B", raw_bytes[:1])[0]
                suffix = "%" if name == "Battery Level" else ""
                icon_str = f" {extra}" if extra else ""
                return {"label": name, "formatted": f"{name}: {val}{suffix}{icon_str}", "promote_to_intel": promote}
            elif dtype == "custom":
                val_str = extra(raw_bytes)
                # Sensor readings become tags; link parameters stay in the GATT map only.
                return {"label": name, "formatted": f"{name}: {val_str}",
                        "promote_to_intel": name != "Preferred Conn Params"}
            elif dtype == "hex":
                return {"label": name, "formatted": f"{name}: {raw_bytes.hex().upper()}", "promote_to_intel": False}
        except Exception:
            pass

    # Attempt clean ASCII text fallback
    try:
        ascii_str = raw_bytes.decode('ascii').strip('\x00').strip()
        if ascii_str.isprintable() and len(ascii_str) > 1:
            return {"label": "ASCII", "formatted": f"ASCII: {ascii_str}", "promote_to_intel": False}
    except Exception:
        pass

    return {"label": "RAW", "formatted": f"HEX: {raw_bytes.hex().upper()}", "promote_to_intel": False}

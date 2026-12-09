"""
SignalTactics - static configuration, Bluetooth constants, and lookup tables.
Split out of signaltactics.py so the main scanner stays readable.
"""
import os
import socket
import platform

__version__ = "0.2.0"   # bump on every release; shown in the UI header and startup banner

IS_LINUX = platform.system() == "Linux"

# --- BLUETOOTH CORE SPECIFICATION CONSTANTS (GHOST MODE) ---
HCI_COMMAND_PKT = 0x01
HCI_EVENT_PKT = 0x04
OGF_LE_CTL = 0x08
OCF_LE_SET_EXT_SCAN_PARAM = 0x0041
OCF_LE_SET_EXT_SCAN_ENABLE = 0x0042
SOL_HCI = getattr(socket, 'SOL_HCI', 0)
HCI_FILTER = 2

APP_CONFIG = {
    "engine_mode": "GHOST" if IS_LINUX else "LIVE",
    "adapters": ["hci0"] if IS_LINUX else ["default"],         
    "active_scan": False if IS_LINUX else True,         
    "alert_threshold": 0.1,       
}

# --- Host platform label (who is running this scanner) ---
def _detect_host_label():
    sysname = platform.system()
    if sysname == "Darwin":
        return "macOS"
    if sysname == "Windows":
        return "Windows"
    if sysname == "Linux":
        try:
            if os.path.exists("/etc/wlanpi-release"):
                return "WLAN Pi"
        except Exception:
            pass
        if "wlanpi" in platform.node().lower():
            return "WLAN Pi"
        return "Linux"
    return sysname or "Host"

HOST_LABEL = _detect_host_label()

TX_POWER_1M = -59  
PATH_LOSS_EXP = 2.5 
MAX_HISTORY = 60                      

OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"

# --- Where SignalTactics keeps its files ---
# Everything the tools write goes under ONE folder: data/ next to the code.
# Set SIGNALTACTICS_DATA to put it somewhere else (an SD card, /var/lib/...).
# data/ is in .gitignore: captures hold other people's devices, never commit them.
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.abspath(os.path.expanduser(
    os.environ.get("SIGNALTACTICS_DATA") or os.path.join(BASE_DIR, "data")))
CAPTURE_DIR = os.path.join(DATA_DIR, "captures")  # capture_<date>.jsonl, events_<date>.jsonl
GATT_DIR = os.path.join(DATA_DIR, "gatt")         # gatt_profile_<id>.json
RECORDING_DIR = os.path.join(DATA_DIR, "recordings")  # recording_<device>_<time>.jsonl (one device only)
OUI_FILE = os.path.join(DATA_DIR, "oui.csv")      # IEEE vendor database (downloaded once)


def capture_path(date_str):
    """Daily device snapshots, one JSON object per line."""
    return os.path.join(CAPTURE_DIR, f"capture_{date_str}.jsonl")


def events_path(date_str):
    """Daily event log: state transitions and proximity hits, one per line."""
    return os.path.join(CAPTURE_DIR, f"events_{date_str}.jsonl")


def ensure_data_dirs():
    for d in (DATA_DIR, CAPTURE_DIR, GATT_DIR, RECORDING_DIR):
        os.makedirs(d, exist_ok=True)
    # Older versions downloaded oui.csv next to the code: move it, do not re-download.
    old = os.path.join(BASE_DIR, "oui.csv")
    if os.path.exists(old) and not os.path.exists(OUI_FILE):
        try:
            os.replace(old, OUI_FILE)
        except OSError:
            pass


try:
    ensure_data_dirs()
except OSError as _e:
    print(f"[!] Could not create the data folder {DATA_DIR}: {_e}")

# Known Manufacturer Company IDs (Expanded for Deep Identity)
MFG_DICT = {
    "004C": "Apple, Inc.", "0006": "Microsoft", "058E": "Meta / Oculus",
    "0075": "Samsung", "01A6": "Google", "00E0": "Google / Nest",
    "0087": "Garmin", "001D": "Qualcomm", "02F9": "Garmin",
    "012D": "Sony Corporation", "00C4": "LG Electronics",
    "065A": "Zound Industries (Marshall)", "0377": "Plejd AB",
    "000D": "Texas Instruments", "000F": "Broadcom", "0011": "Widcomm, Inc. (legacy)", "0014": "Mitsubishi Electric", "01C8": "Poly-Control (Danalock)", "01D1": "August Home", "027F": "ruwido austria", "0334": "Airthings ASA", "0553": "Nintendo", "06D0": "Etekcity (VeSync)", "0A73": "Innohome Oy", "0C2E": "Easee AS", "0B27": "Lumi United (Aqara)",
    "0040": "Seiko Epson", "0065": "Hewlett-Packard",
    "05A7": "Sonos", "009E": "Bose", "0057": "Harman / JBL", "014F": "B&W Group Ltd.", "0CC2": "Anker",
    "00CC": "Beats", "0157": "Huami (Amazfit/Mi Band)", "006B": "Polar",
    "009F": "Suunto", "03FF": "Withings", "038F": "Xiaomi", "02E5": "Espressif",
    "0059": "Nordic Semiconductor", "0E29": "Flipper Devices", "067C": "Tile",
    "08C3": "Chipolo", "01DA": "Logitech", "0171": "Amazon"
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
    "FCB2": "Unwanted Tracker Detection", "FCF1": "Google", "FEF3": "Google",
    "FD5A": "Samsung Find", "FD85": "Husqvarna", "FE5D": "Grundfos", "FEB8": "Meta",
    "FE0B": "ruwido", "FE24": "August Home", "1853": "Common Audio (LE Audio)",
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

"""
SignalTactics - vendor identification: IEEE OUI database + known-identity and
high-value-target overrides.
"""
import os
import csv
import io
import urllib.request

from st_config import OUI_URL, OUI_FILE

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

OUI_DB = {}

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


ANONYMOUS = "Anonymous advertiser (no address)"


def get_vendor(mac, addr_type="public"):
    # Windows reports address 0 for an advertisement sent without an address
    # (Bluetooth 5 anonymous advertising); the IEEE prefix 00:00:00 would
    # otherwise name it "XEROX CORPORATION".
    if mac.replace(":", "").replace("-", "").strip("0") == "":
        return ANONYMOUS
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



"""
SignalTactics - per-packet advertising data on Windows.

Windows reports a device's regular advertisement and its scan response as
separate events. Bleak's WinRT backend pairs the latest of each per address and
merges them into one AdvertisementData, keyed by company ID for manufacturer
data, so the scan response's payload overwrites the advertisement's payload
when both use the same company ID.

An iPhone does exactly that: its advertisement carries Apple Nearby Info (lock
bit, Wi-Fi, mobile data, the key-period tag) and its scan response carries the
Apple overflow area plus the foreground app's service UUID. Merged, Nearby Info
disappears after the first scan response, and a stale app UUID can outlive the
app. GHOST (raw HCI) and macOS deliver one packet at a time and are unaffected.

single_packet() rebuilds the manufacturer data, service UUIDs and local name
from the one event that just arrived, only when the two events share a company ID (the case
where data is lost). Anything else is returned unchanged. Pure Python, duck
typed against Bleak's (sender, RawAdvData(adv, scan)) platform data, and it
falls back to Bleak's merged view on any surprise.

Contributed by: @KjetilTeigen (TeigenRF)
"""


def single_packet(adv):
    """AdvertisementData for the newest WinRT event only, when merging lost data."""
    pd = getattr(adv, "platform_data", None)
    if not isinstance(pd, tuple) or len(pd) != 2:
        return adv
    raw = pd[1]
    a, s = getattr(raw, "adv", None), getattr(raw, "scan", None)
    if a is None or s is None:
        return adv
    try:
        ids_a = {m.company_id for m in a.advertisement.manufacturer_data}
        ids_s = {m.company_id for m in s.advertisement.manufacturer_data}
        if not ids_a & ids_s:
            return adv          # nothing overwritten: keep Bleak's merged view
        newest = a if a.timestamp >= s.timestamp else s
        mfg = {m.company_id: bytes(m.data) for m in newest.advertisement.manufacturer_data}
        uuids = [str(u) for u in newest.advertisement.service_uuids]
        name = newest.advertisement.local_name or None
        return adv._replace(manufacturer_data=mfg, service_uuids=uuids, local_name=name)
    except Exception:
        return adv

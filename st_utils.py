"""
SignalTactics - small pure helpers: RSSI smoothing, distance, UUID/class parsing.
"""
from st_config import TX_POWER_1M, PATH_LOSS_EXP, COMMON_UUIDS

class KalmanFilter:
    def __init__(self, process_variance=0.001, measurement_variance=10.0):
        self.q = process_variance
        self.r = measurement_variance
        self.x = None
        self.p = 1.0

    def update(self, measurement):
        if self.x is None:
            self.x = measurement
            return self.x
        p_prior = self.p + self.q
        k = p_prior / (p_prior + self.r)
        self.x = self.x + k * (measurement - self.x)
        self.p = (1 - k) * p_prior
        return self.x


def calc_dist(rssi, tx_power=None):
    # RSSI-to-distance is approximate and depends on the transmitter's power.
    # When a device advertises its TX power, use it to adjust the 1 m reference,
    # so a low-power beacon (e.g. a TV in deep standby) is not shown as far
    # farther than it really is. The ~41 dB offset approximates free-space path
    # loss at 1 m for 2.4 GHz.
    ref = TX_POWER_1M
    try:
        if tx_power is not None:
            tx = int(tx_power)
            if -100 <= tx <= 20:
                ref = tx - 41
    except (ValueError, TypeError):
        pass
    return round(10 ** ((ref - rssi) / (10 * PATH_LOSS_EXP)), 2)


def parse_uuids(uuid_list):
    names = []
    for u in uuid_list:
        u_upper = u.upper()
        short_uuid = u_upper[4:8] if len(u_upper) >= 36 and u_upper.endswith("-0000-1000-8000-00805F9B34FB") else u_upper
        if short_uuid in COMMON_UUIDS: names.append(COMMON_UUIDS[short_uuid])
        elif u_upper in COMMON_UUIDS: names.append(COMMON_UUIDS[u_upper])
        elif len(short_uuid) == 4: names.append(f"0x{short_uuid}")
    return list(set(names))


def parse_cod(cod_val):
    try:
        if not cod_val: return ""
        cod = int(cod_val)
        major_class = (cod >> 8) & 0x1F
        classes = {
            1: "Computer", 2: "Phone", 3: "Network AP",
            4: "Audio/Video", 5: "Peripheral", 6: "Imaging",
            7: "Wearable", 8: "Toy", 9: "Health Device"
        }
        return classes.get(major_class, f"0x{cod:06X}")
    except:
        return str(cod_val)


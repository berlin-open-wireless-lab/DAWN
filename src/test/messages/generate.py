#!/usr/bin/env python3
# Generate the sync message test vectors used by run_tests.sh / test_msg.
# The generated .json files are committed; rerun this after editing it.
import json
import os

def wrap(method, data):
    return json.dumps({"method": method, "data": json.dumps(data)})

ap = {"clients": {}, "bssid": "AA:BB:CC:DD:EE:01", "freq": 5180, "ht_supported": True, "vht_supported": True}

metric = {k: 1 for k in ["min_probe_count", "bandwidth_threshold", "use_station_count", "max_station_diff",
    "eval_probe_req", "eval_auth_req", "eval_assoc_req", "kicking", "kicking_threshold", "deny_auth_reason",
    "deny_assoc_reason", "min_number_to_kick", "chan_util_avg_period", "set_hostapd_nr", "duration"]}
band = {k: 1 for k in ["initial_score", "ht_support", "vht_support", "no_ht_support", "no_vht_support", "rssi",
    "rssi_val", "low_rssi", "low_rssi_val", "chan_util", "max_chan_util", "chan_util_val", "max_chan_util_val",
    "rssi_weight", "rssi_center"]}
metric["band_metrics"] = {"802_11g": band, "802_11a": band, "802_11ax": band}
times = {k: 10 for k in ["update_client", "remove_client", "remove_probe", "remove_ap", "update_hostapd",
    "update_tcp_con", "update_chan_util", "update_beacon_reports", "con_timeout"]}

# One station roughly as hostapd's get_clients reports it
station = {"auth": True, "assoc": True, "authorized": True, "preauth": False, "wds": False, "wmm": True,
    "ht": True, "vht": True, "wps": False, "mfp": True, "rrm": [115, 16, 145, 0, 4], "aid": 1,
    "signature": "wifi4|probe:0,1,45,127,107,191,221(0017f2,10),htcap:006f|assoc:0,1,33,36,48,70,45,191"}

band_missing_option = dict(band)
del band_missing_option["rssi_center"]

vectors = {
    # Malformed or hostile messages
    "01_deauth_missing_fields": wrap("deauth", {"x": 1}),
    "02_probe_missing_fields": wrap("probe", {"x": 1}),
    "03_clients_long_ssid": wrap("clients", dict(ap, ssid="S" * 600, clients={"11:22:33:44:55:66": station})),
    "04_clients_no_ht": wrap("clients", {"clients": {}, "bssid": "AA:BB:CC:DD:EE:01", "freq": 5180, "ssid": "x"}),
    "05_uci_version_only": wrap("uci", {"version": "3"}),
    "06_uci_valid": wrap("uci", {"version": "3", "metric": dict(metric, rrm_mode="pat"), "times": times}),
    "07_uci_long_rrm_mode": wrap("uci", {"version": "3", "metric": dict(metric, rrm_mode="A" * 1500), "times": times}),
    "08_clients_long_iface_hostname": wrap("clients", dict(ap, ssid="x", iface="I" * 64, hostname="H" * 255)),
    "09_clients_empty_rrm": wrap("clients", dict(ap, ssid="x", clients={"11:22:33:44:55:66": {"rrm": [], "aid": 5}})),
    "10_clients_long_signature": wrap("clients", dict(ap, ssid="x", clients={"11:22:33:44:55:66": dict(station, signature="G" * 1100)})),
    "11_setprobe_missing_fields": wrap("setprobe", {"x": 1}),
    "12_clients_bad_station_name": wrap("clients", dict(ap, ssid="x", clients={"not-a-mac": station})),
    "13_uci_band_option_missing": wrap("uci", {"version": "3", "metric": dict(metric, rrm_mode="pat",
        band_metrics={"802_11g": band, "802_11a": band_missing_option}), "times": times}),
    "14_uci_no_times": wrap("uci", {"version": "3", "metric": dict(metric, rrm_mode="pat")}),
    "17_uci_bad_rrm_mode": wrap("uci", {"version": "3", "metric": dict(metric, rrm_mode="P%s"), "times": times}),
    # Valid messages, which must keep working
    "15_clients_valid": wrap("clients", dict(ap, ssid="MyNetwork", iface="phy1-ap0", hostname="ap-livingroom",
        neighbor_report="aabbccddeeefef190000802409070603000a00", channel_utilization=40, num_sta=1,
        clients={"11:22:33:44:55:66": station})),
    "16_probe_valid": wrap("probe", {"bssid": "AA:BB:CC:DD:EE:01", "address": "11:22:33:44:55:66",
        "target": "AA:BB:CC:DD:EE:01", "signal": -60, "freq": 5180, "ht_capabilities": 1, "vht_capabilities": 1}),
}

here = os.path.dirname(os.path.abspath(__file__))
for name, text in vectors.items():
    with open(os.path.join(here, name + ".json"), "w") as f:
        f.write(text)

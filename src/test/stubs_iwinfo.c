// Host test stubs for dawn_iwinfo.c, which needs libiwinfo and nl80211.
// Every query reports "no information".

#include <limits.h>
#include <string.h>

#include "dawn_iwinfo.h"

char hostapd_dir_glob[HOSTAPD_DIR_LEN];

int get_rssi_iwinfo(struct dawn_mac client_addr)
{
    return INT_MIN;
}

int get_expected_throughput_iwinfo(struct dawn_mac client_addr)
{
    return INT_MIN;
}

int get_bandwidth_iwinfo(struct dawn_mac client_addr, float *rx_rate, float *tx_rate)
{
    return 0;
}

int compare_essid_iwinfo(struct dawn_mac bssid_addr, struct dawn_mac bssid_addr_to_compare)
{
    return -1;
}

int get_expected_throughput(const char *ifname, struct dawn_mac client_addr)
{
    return INT_MIN;
}

int get_bssid(const char *ifname, uint8_t bssid_addr[])
{
    memset(bssid_addr, 0, ETH_ALEN);
    return 0;
}

int get_ssid(const char *ifname, char *ssid, size_t ssidmax)
{
    if (ssidmax)
        ssid[0] = '\0';
    return 0;
}

int get_channel_utilization(const char *ifname, uint64_t *last_channel_time, uint64_t *last_channel_time_busy)
{
    return 0;
}

int support_ht(const char *ifname)
{
    return 0;
}

int support_vht(const char *ifname)
{
    return 0;
}

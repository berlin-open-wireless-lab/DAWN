#ifndef DAWN_TEST_STUBS_H
#define DAWN_TEST_STUBS_H

// Call counters of the host test stubs (stubs_ubus.c, stubs_uci.c,
// stubs_iwinfo.c), which stand in for the parts of DAWN that need a running
// ubus, uci or nl80211.
struct stub_counts {
    int uci_set_network;
    int bss_transition_request;
    int wnm_disassoc_imminent;
    int ubus_send_probe_via_network;
};

extern struct stub_counts stub_counts;

#endif

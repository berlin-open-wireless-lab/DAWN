// Host test stubs for the functions of ubus.c that msghandler.c and
// datastorage.c call.  They do nothing apart from counting calls.

#include <libubox/blobmsg_json.h>

#include "datastorage.h"
#include "ubus.h"
#include "stubs.h"

struct stub_counts stub_counts;

void ubus_set_nr_from_clients(struct kicking_nr* ap_list)
{
}

int ubus_send_beacon_request(client *c, ap *a, int d, int id)
{
    return 0;
}

int parse_add_mac_to_file(struct blob_attr* msg)
{
    return 0;
}

int ubus_send_probe_via_network(struct probe_entry_s *probe_entry, bool is_beacon)
{
    stub_counts.ubus_send_probe_via_network++;
    return 0;
}

void add_client_update_timer(time_t time)
{
}

void del_client_interface(uint32_t id, const struct dawn_mac client_addr, uint32_t reason, uint8_t deauth, uint32_t ban_time)
{
}

int send_set_probe(struct dawn_mac client_addr)
{
    return 0;
}

int wnm_disassoc_imminent(uint32_t id, const struct dawn_mac client_addr, struct kicking_nr* neighbor_list, int threshold, uint32_t duration)
{
    stub_counts.wnm_disassoc_imminent++;
    return 0;
}

int bss_transition_request(uint32_t id, const struct dawn_mac client_addr, struct kicking_nr* neighbor_list, uint32_t duration)
{
    stub_counts.bss_transition_request++;
    return 0;
}

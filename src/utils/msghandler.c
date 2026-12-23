#include <libubus.h>
#include <stdarg.h>

#include "memory_utils.h"
#include "dawn_uci.h"
#include "datastorage.h"
#include "ubus.h"
#include "msghandler.h"


static struct blob_buf network_buf;
static struct blob_buf data_buf;

enum {
    NETWORK_METHOD,
    NETWORK_DATA,
    __NETWORK_MAX,
};

static const struct blobmsg_policy network_policy[__NETWORK_MAX] = {
        [NETWORK_METHOD] = {.name = "method", .type = BLOBMSG_TYPE_STRING},
        [NETWORK_DATA] = {.name = "data", .type = BLOBMSG_TYPE_STRING},
};

enum {
    HOSTAPD_NOTIFY_BSSID_ADDR,
    HOSTAPD_NOTIFY_CLIENT_ADDR,
    __HOSTAPD_NOTIFY_MAX,
};

static const struct blobmsg_policy hostapd_notify_policy[__HOSTAPD_NOTIFY_MAX] = {
        [HOSTAPD_NOTIFY_BSSID_ADDR] = {.name = "bssid", .type = BLOBMSG_TYPE_STRING},
        [HOSTAPD_NOTIFY_CLIENT_ADDR] = {.name = "address", .type = BLOBMSG_TYPE_STRING},
};

enum {
    PROB_BSSID_ADDR,
    PROB_CLIENT_ADDR,
    PROB_TARGET_ADDR,
    PROB_SIGNAL,
    PROB_FREQ,
    PROB_HT_CAPABILITIES,
    PROB_VHT_CAPABILITIES,
    PROB_RCPI,
    PROB_RSNI,
    __PROB_MAX,
};

static const struct blobmsg_policy prob_policy[__PROB_MAX] = {
        [PROB_BSSID_ADDR] = {.name = "bssid", .type = BLOBMSG_TYPE_STRING},
        [PROB_CLIENT_ADDR] = {.name = "address", .type = BLOBMSG_TYPE_STRING},
        [PROB_TARGET_ADDR] = {.name = "target", .type = BLOBMSG_TYPE_STRING},
        [PROB_SIGNAL] = {.name = "signal", .type = BLOBMSG_TYPE_INT32},
        [PROB_FREQ] = {.name = "freq", .type = BLOBMSG_TYPE_INT32},
        // hostapd sends a table, DAWN peers send an integer: see dawn_get_capability()
        [PROB_HT_CAPABILITIES] = {.name = "ht_capabilities", .type = BLOBMSG_TYPE_UNSPEC},
        [PROB_VHT_CAPABILITIES] = {.name = "vht_capabilities", .type = BLOBMSG_TYPE_UNSPEC},
        [PROB_RCPI] = {.name = "rcpi", .type = BLOBMSG_TYPE_INT32},
        [PROB_RSNI] = {.name = "rsni", .type = BLOBMSG_TYPE_INT32},
};

enum {
    CLIENT_TABLE,
    CLIENT_TABLE_BSSID,
    CLIENT_TABLE_SSID,
    CLIENT_TABLE_FREQ,
    CLIENT_TABLE_HT,
    CLIENT_TABLE_VHT,
    CLIENT_TABLE_CHAN_UTIL,
    CLIENT_TABLE_NUM_STA,
    //CLIENT_TABLE_COL_DOMAIN,
    //CLIENT_TABLE_BANDWIDTH,
    CLIENT_TABLE_WEIGHT,
    CLIENT_TABLE_NEIGHBOR,
    CLIENT_TABLE_IFACE,
    CLIENT_TABLE_HOSTNAME,
    __CLIENT_TABLE_MAX,
};

static const struct blobmsg_policy client_table_policy[__CLIENT_TABLE_MAX] = {
        [CLIENT_TABLE] = {.name = "clients", .type = BLOBMSG_TYPE_TABLE},
        [CLIENT_TABLE_BSSID] = {.name = "bssid", .type = BLOBMSG_TYPE_STRING},
        [CLIENT_TABLE_SSID] = {.name = "ssid", .type = BLOBMSG_TYPE_STRING},
        [CLIENT_TABLE_FREQ] = {.name = "freq", .type = BLOBMSG_TYPE_INT32},
        [CLIENT_TABLE_HT] = {.name = "ht_supported", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_TABLE_VHT] = {.name = "vht_supported", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_TABLE_CHAN_UTIL] = {.name = "channel_utilization", .type = BLOBMSG_TYPE_INT32},
        [CLIENT_TABLE_NUM_STA] = {.name = "num_sta", .type = BLOBMSG_TYPE_INT32},
        //[CLIENT_TABLE_COL_DOMAIN] = {.name = "collision_domain", .type = BLOBMSG_TYPE_INT32},
        //[CLIENT_TABLE_BANDWIDTH] = {.name = "bandwidth", .type = BLOBMSG_TYPE_INT32},
        [CLIENT_TABLE_WEIGHT] = {.name = "ap_weight", .type = BLOBMSG_TYPE_INT32},
        [CLIENT_TABLE_NEIGHBOR] = {.name = "neighbor_report", .type = BLOBMSG_TYPE_STRING},
        [CLIENT_TABLE_IFACE] = {.name = "iface", .type = BLOBMSG_TYPE_STRING},
        [CLIENT_TABLE_HOSTNAME] = {.name = "hostname", .type = BLOBMSG_TYPE_STRING},
};

enum {
    CLIENT_SIGNATURE,
    CLIENT_AUTH,
    CLIENT_ASSOC,
    CLIENT_AUTHORIZED,
    CLIENT_PREAUTH,
    CLIENT_WDS,
    CLIENT_WMM,
    CLIENT_HT,
    CLIENT_VHT,
    CLIENT_WPS,
    CLIENT_MFP,
    CLIENT_AID,
    CLIENT_RRM,
    __CLIENT_MAX,
};

static const struct blobmsg_policy client_policy[__CLIENT_MAX] = {
        [CLIENT_SIGNATURE] = {.name = "signature", .type = BLOBMSG_TYPE_STRING},
        [CLIENT_AUTH] = {.name = "auth", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_ASSOC] = {.name = "assoc", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_AUTHORIZED] = {.name = "authorized", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_PREAUTH] = {.name = "preauth", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_WDS] = {.name = "wds", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_WMM] = {.name = "wmm", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_HT] = {.name = "ht", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_VHT] = {.name = "vht", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_WPS] = {.name = "wps", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_MFP] = {.name = "mfp", .type = BLOBMSG_TYPE_INT8},
        [CLIENT_AID] = {.name = "aid", .type = BLOBMSG_TYPE_INT32},
        [CLIENT_RRM] = {.name = "rrm", .type = BLOBMSG_TYPE_ARRAY},
};

static int handle_set_probe(struct blob_attr* msg);

static int handle_uci_config(struct blob_attr* msg);


int parse_to_hostapd_notify(struct blob_attr* msg, hostapd_notify_entry* notify_req) {
    struct blob_attr* tb[__HOSTAPD_NOTIFY_MAX];

    dawnlog_debug_func("Entering...");

    blobmsg_parse(hostapd_notify_policy, __HOSTAPD_NOTIFY_MAX, tb, blob_data(msg), blob_len(msg));

    if (hwaddr_aton(blobmsg_data(tb[HOSTAPD_NOTIFY_BSSID_ADDR]), notify_req->bssid_addr.u8))
        return UBUS_STATUS_INVALID_ARGUMENT;

    if (hwaddr_aton(blobmsg_data(tb[HOSTAPD_NOTIFY_CLIENT_ADDR]), notify_req->client_addr.u8))
        return UBUS_STATUS_INVALID_ARGUMENT;

    return 0;
}

// A capability is either a table of capability details (hostapd) or an
// integer flag (DAWN peers, see ubus_send_probe_via_network()).  Peer
// messages go through JSON, which gives INT8 (bool), INT32 or INT64.
static uint8_t dawn_get_capability(struct blob_attr* attr)
{
    if (!attr)
        return 0;

    switch (blobmsg_type(attr)) {
    case BLOBMSG_TYPE_TABLE:
    case BLOBMSG_TYPE_ARRAY:
        return 1;
    case BLOBMSG_TYPE_INT8:
        return blobmsg_get_u8(attr) ? 1 : 0;
    case BLOBMSG_TYPE_INT32:
        return blobmsg_get_u32(attr) ? 1 : 0;
    case BLOBMSG_TYPE_INT64:
        return blobmsg_get_u64(attr) ? 1 : 0;
    default:
        return 0;
    }
}

probe_entry *parse_to_probe_req(struct blob_attr* msg) {
    struct blob_attr* tb[__PROB_MAX];

    dawnlog_debug_func("Entering...");

    probe_entry* prob_req = dawn_calloc(1, sizeof(probe_entry));
    if (prob_req == NULL)
    {
        dawnlog_error("dawn_calloc of probe_entry failed!\n");
        return NULL;
    }

    blobmsg_parse(prob_policy, __PROB_MAX, tb, blob_data(msg), blob_len(msg));

    if (hwaddr_aton(blobmsg_data(tb[PROB_BSSID_ADDR]), prob_req->bssid_addr.u8))
    {
        dawn_free(prob_req);
        prob_req = NULL;
        return NULL;
    }

    if (hwaddr_aton(blobmsg_data(tb[PROB_CLIENT_ADDR]), prob_req->client_addr.u8))
    {
        dawn_free(prob_req);
        prob_req = NULL;
        return NULL;
    }

    if (hwaddr_aton(blobmsg_data(tb[PROB_TARGET_ADDR]), prob_req->target_addr.u8))
    {
        dawn_free(prob_req);
        prob_req = NULL;
        return NULL;
    }

    if (tb[PROB_SIGNAL]) {
        prob_req->signal = blobmsg_get_u32(tb[PROB_SIGNAL]);
    }
    else
        prob_req->signal = 0;

    if (tb[PROB_FREQ]) {
        prob_req->freq = blobmsg_get_u32(tb[PROB_FREQ]);
    }
    else {
        prob_req->freq = 0;
    }

    if (tb[PROB_RCPI]) {
        prob_req->rcpi = blobmsg_get_u32(tb[PROB_RCPI]);
    }
    else {
        prob_req->rcpi = -1;
    }

    if (tb[PROB_RSNI]) {
        prob_req->rsni = blobmsg_get_u32(tb[PROB_RSNI]);
    }
    else {
        prob_req->rsni = -1;
    }

    prob_req->ht_capabilities = dawn_get_capability(tb[PROB_HT_CAPABILITIES]);
    prob_req->vht_capabilities = dawn_get_capability(tb[PROB_VHT_CAPABILITIES]);

    return prob_req;
}

int handle_deauth_req(struct blob_attr* msg) {

    dawnlog_debug_func("Entering...");

    hostapd_notify_entry notify_req;
    if (parse_to_hostapd_notify(msg, &notify_req)) {
        dawnlog_warning("Parse of deauth failed!\n");
        return UBUS_STATUS_INVALID_ARGUMENT;
    }

    dawn_mutex_lock(&client_array_mutex);

    client_array_delete_bc(notify_req.bssid_addr, notify_req.client_addr);
    kick_request_forget(notify_req.bssid_addr, notify_req.client_addr);
    beacon_refusal_forget(notify_req.bssid_addr, notify_req.client_addr);

    dawn_mutex_unlock(&client_array_mutex);

    dawnlog_debug("[WC] Deauth: %s\n", "deauth");

    return 0;
}

// The client answered a BSS transition request.  Whatever the answer is, it
// does listen to the requests.
int handle_bss_transition_response(struct blob_attr* msg) {

    dawnlog_debug_func("Entering...");

    hostapd_notify_entry notify_req;
    if (parse_to_hostapd_notify(msg, &notify_req))
        return 0;

    dawn_mutex_lock(&client_array_mutex);

    kick_request_forget(notify_req.bssid_addr, notify_req.client_addr);

    dawn_mutex_unlock(&client_array_mutex);

    return 0;
}

static int handle_set_probe(struct blob_attr* msg) {

    dawnlog_debug_func("Entering...");

    hostapd_notify_entry notify_req;
    if (parse_to_hostapd_notify(msg, &notify_req)) {
        dawnlog_warning("Parse of setprobe failed!\n");
        return UBUS_STATUS_INVALID_ARGUMENT;
    }

    probe_array_set_all_probe_count(notify_req.client_addr, dawn_metric.min_probe_count);

    return 0;
}

int handle_network_msg(char* msg) {
    struct blob_attr* tb[__NETWORK_MAX];
    char* method;
    char* data;

    dawnlog_debug_func("Entering...");

    blob_buf_init(&network_buf, 0);
    // dawn_regmem(&network_buf);
    blobmsg_add_json_from_string(&network_buf, msg);

    blobmsg_parse(network_policy, __NETWORK_MAX, tb, blob_data(network_buf.head), blob_len(network_buf.head));

    if (!tb[NETWORK_METHOD] || !tb[NETWORK_DATA]) {
        return -1;
    }

    method = blobmsg_data(tb[NETWORK_METHOD]);
    data = blobmsg_data(tb[NETWORK_DATA]);

    dawnlog_debug("Network Method new: %s : %s\n", method, msg);

    blob_buf_init(&data_buf, 0);
    // dawn_regmem(&data_buf);
    blobmsg_add_json_from_string(&data_buf, data);

    if (!data_buf.head) {
        dawnlog_warning("Data header not formed!");
        return -1;
    }

    if (blob_len(data_buf.head) <= 0) {
        dawnlog_warning("Data header invalid length!");
        return -1;
    }

    if (strlen(method) < 2) {
        return -1;
    }

    // add inactive death...

// TODO: strncmp() look wrong - should all tests be for n = 5 characters? Shorthand checks?
    if (strncmp(method, "probe", 5) == 0) {
        probe_entry *entry = parse_to_probe_req(data_buf.head);
        if (entry != NULL) {
            dawn_mutex_lock(&probe_array_mutex);

            dawn_mutex_require(&probe_array_mutex);
            if (entry != insert_to_probe_array(entry, false, false, time(0)))
            {
                // insert found an existing entry, rather than linking in our new one
                dawnlog_info("Remote PROBE updated client / BSSID = " MACSTR " / " MACSTR " \n",
                        MAC2STR(entry->client_addr.u8), MAC2STR(entry->bssid_addr.u8));

                dawn_free(entry);
                entry = NULL;
            }
            else
            {
                dawnlog_info("Remote PROBE is for new client / BSSID = " MACSTR " / " MACSTR " \n",
                        MAC2STR(entry->client_addr.u8), MAC2STR(entry->bssid_addr.u8));
            }

            dawn_mutex_unlock(&probe_array_mutex);
        }
    }
    else if (strncmp(method, "clients", 5) == 0) {
        parse_to_clients(data_buf.head);
    }
    else if (strncmp(method, "deauth", 5) == 0) {
        dawnlog_debug("METHOD DEAUTH\n");
        handle_deauth_req(data_buf.head);
    }
    else if (strncmp(method, "setprobe", 5) == 0) {
        dawnlog_debug("HANDLING SET PROBE!\n");
        handle_set_probe(data_buf.head);
    }
    else if (strncmp(method, "addmac", 5) == 0) {
        parse_add_mac_to_file(data_buf.head);
    }
    else if (strncmp(method, "macfile", 5) == 0) {
        parse_add_mac_to_file(data_buf.head);
    }
    else if (strncmp(method, "uci", 2) == 0) { // TODO: Should this be 3 or is something special happening?
        dawnlog_debug("HANDLING UCI!\n");
        handle_uci_config(data_buf.head);
    }
    else
    {
        dawnlog_warning("No method found for: %s\n", method);
    }

    blob_buf_free(&data_buf);
    // dawn_unregmem(&data_buf);

    blob_buf_free(&network_buf);
    // dawn_unregmem(&network_buf);

    return 0;
}

static uint8_t
dump_rrm_data(struct blob_attr* head)
{
    dawnlog_debug_func("Entering...");

    if (blob_id(head) != BLOBMSG_TYPE_INT32) {
        dawnlog_error("wrong type of rrm array.\n");
        return 0;
    }
    return (uint8_t)blobmsg_get_u32(head);
}

// TOOD: Refactor this!
static void
dump_client(struct blob_attr** tb, struct dawn_mac client_addr, const char* bssid_addr, uint32_t freq, uint8_t ht_supported,
    uint8_t vht_supported) {
    dawnlog_debug_func("Entering...");

    // Zeroed, because only the fields present in the message are set below
    client *client_entry = dawn_calloc(1, sizeof(struct client_s));
    if (client_entry == NULL)
    {
        dawnlog_error("dawn_calloc of client entry failed!\n");
        return;
    }

    hwaddr_aton(bssid_addr, client_entry->bssid_addr.u8);
    client_entry->client_addr = client_addr;
    client_entry->freq = freq;
    client_entry->ht_supported = ht_supported;
    client_entry->vht_supported = vht_supported;

    if (tb[CLIENT_AUTH]) {
        client_entry->auth = blobmsg_get_u8(tb[CLIENT_AUTH]);
    }
    if (tb[CLIENT_ASSOC]) {
        client_entry->assoc = blobmsg_get_u8(tb[CLIENT_ASSOC]);
    }
    if (tb[CLIENT_AUTHORIZED]) {
        client_entry->authorized = blobmsg_get_u8(tb[CLIENT_AUTHORIZED]);
    }
    if (tb[CLIENT_PREAUTH]) {
        client_entry->preauth = blobmsg_get_u8(tb[CLIENT_PREAUTH]);
    }
    if (tb[CLIENT_WDS]) {
        client_entry->wds = blobmsg_get_u8(tb[CLIENT_WDS]);
    }
    if (tb[CLIENT_WMM]) {
        client_entry->wmm = blobmsg_get_u8(tb[CLIENT_WMM]);
    }
    if (tb[CLIENT_HT]) {
        client_entry->ht = blobmsg_get_u8(tb[CLIENT_HT]);
    }
    if (tb[CLIENT_VHT]) {
        client_entry->vht = blobmsg_get_u8(tb[CLIENT_VHT]);
    }
    if (tb[CLIENT_WPS]) {
        client_entry->wps = blobmsg_get_u8(tb[CLIENT_WPS]);
    }
    if (tb[CLIENT_MFP]) {
        client_entry->mfp = blobmsg_get_u8(tb[CLIENT_MFP]);
    }
    if (tb[CLIENT_AID]) {
        client_entry->aid = blobmsg_get_u32(tb[CLIENT_AID]);
    }
    /* RRM Caps */
    client_entry->rrm_enabled_capa = 0;
    if (tb[CLIENT_RRM]) {
        // get the first byte from rrm array; the array may be empty
        struct blob_attr *cur;
        int rem;

        blobmsg_for_each_attr(cur, tb[CLIENT_RRM], rem) {
            client_entry->rrm_enabled_capa = dump_rrm_data(cur);
            break;
        }
    }

    // copy signature, truncated if necessary: it is only shown, never evaluated
    if (tb[CLIENT_SIGNATURE]) {
        strncpy(client_entry->signature, blobmsg_data(tb[CLIENT_SIGNATURE]), SIGNATURE_LEN - 1);
        client_entry->signature[SIGNATURE_LEN - 1] = '\0';
    }
    else
    {
        memset(client_entry->signature, 0, SIGNATURE_LEN);
    }

    dawn_mutex_lock(&client_array_mutex);
    // If entry was already in list we get back the old entry, which needs to be freed
    client* prev_entry = client_array_update_entry(client_entry, time(0));
    if (prev_entry)
    {
        dawn_free(prev_entry);
        prev_entry = NULL;
    }

    dawn_mutex_unlock(&client_array_mutex);
}

static int
dump_client_table(struct blob_attr* head, int len, const char* bssid_addr, uint32_t freq, uint8_t ht_supported,
    uint8_t vht_supported) {
    struct blob_attr* attr;
    struct blobmsg_hdr* hdr;
    int station_count = 0;

    dawnlog_debug_func("Entering...");

    __blob_for_each_attr(attr, head, len)
    {
        struct dawn_mac client_addr;

        hdr = blob_data(attr);

        // Each station is a table named after its MAC address
        if (blobmsg_type(attr) != BLOBMSG_TYPE_TABLE || hwaddr_aton((char*)hdr->name, client_addr.u8)) {
            dawnlog_warning("Skipping malformed station entry in clients message\n");
            continue;
        }

        struct blob_attr* tb[__CLIENT_MAX];
        blobmsg_parse(client_policy, __CLIENT_MAX, tb, blobmsg_data(attr), blobmsg_len(attr));
        //char* str = blobmsg_format_json_indent(attr, true, -1);

        // hostapd keeps a station which it has disassociated in its list
        // until it deauthenticates it, which can be half a minute later.
        if (tb[CLIENT_ASSOC] && !blobmsg_get_u8(tb[CLIENT_ASSOC]))
            continue;

        dump_client(tb, client_addr, bssid_addr, freq, ht_supported, vht_supported);
        station_count++;
    }
    return station_count;
}

int parse_to_clients(struct blob_attr* msg) {
    struct blob_attr* tb[__CLIENT_TABLE_MAX];

    dawnlog_debug_func("Entering...");

    if (!msg) {
        return -1;
    }

    if (!blob_data(msg)) {
        return -1;
    }

    if (blob_len(msg) <= 0) {
        return -1;
    }

    blobmsg_parse(client_table_policy, __CLIENT_TABLE_MAX, tb, blob_data(msg), blob_len(msg));

    // Get clients
    if (tb[CLIENT_TABLE] && tb[CLIENT_TABLE_BSSID] && tb[CLIENT_TABLE_FREQ] && tb[CLIENT_TABLE_SSID]) {
        struct dawn_mac bssid;

        if (hwaddr_aton(blobmsg_data(tb[CLIENT_TABLE_BSSID]), bssid.u8)) {
            dawnlog_warning("Parse of clients message failed: bad BSSID\n");
            return -1;
        }

        size_t ssid_len = strlen(blobmsg_get_string(tb[CLIENT_TABLE_SSID]));
        if (ssid_len > SSID_MAX_LEN) {
            dawnlog_warning("Parse of clients message failed: SSID is %zu bytes long\n", ssid_len);
            return -1;
        }

        // Linux limits interface and host names well below these sizes
        if ((tb[CLIENT_TABLE_IFACE] && strlen(blobmsg_get_string(tb[CLIENT_TABLE_IFACE])) >= MAX_INTERFACE_NAME) ||
            (tb[CLIENT_TABLE_HOSTNAME] && strlen(blobmsg_get_string(tb[CLIENT_TABLE_HOSTNAME])) >= HOST_NAME_MAX)) {
            dawnlog_warning("Parse of clients message failed: interface or host name too long\n");
            return -1;
        }

        // Get AP.  Zeroed, so that strings are terminated and fields the
        // message does not set are 0.
        ap *ap_entry = dawn_calloc(1, sizeof(struct ap_s));
        if (ap_entry == NULL) {
            dawnlog_error("dawn_calloc of AP entry failed!\n");
            return -1;
        }

        ap_entry->bssid_addr = bssid;
        ap_entry->freq = blobmsg_get_u32(tb[CLIENT_TABLE_FREQ]);

        if (tb[CLIENT_TABLE_HT]) {
            ap_entry->ht_support = blobmsg_get_u8(tb[CLIENT_TABLE_HT]);
        }
        else {
            ap_entry->ht_support = false;
        }

        if (tb[CLIENT_TABLE_VHT]) {
            ap_entry->vht_support = blobmsg_get_u8(tb[CLIENT_TABLE_VHT]);
        }
        else
        {
            ap_entry->vht_support = false;
        }

        if (tb[CLIENT_TABLE_CHAN_UTIL]) {
            ap_entry->channel_utilization = blobmsg_get_u32(tb[CLIENT_TABLE_CHAN_UTIL]);
        }
        else // if this is not existing set to 0?  //TODO: Consider setting to a value that will not mislead eval_probe_metric(), eg dawn_metric.chan_util_val?
        {
            ap_entry->channel_utilization = 0;
        }

        memcpy(ap_entry->ssid, blobmsg_get_string(tb[CLIENT_TABLE_SSID]), ssid_len + 1);
#if 0 // Pending deletion if no longer required
        if (tb[CLIENT_TABLE_COL_DOMAIN]) {
            ap_entry->collision_domain = blobmsg_get_u32(tb[CLIENT_TABLE_COL_DOMAIN]);
        }
        else {
            ap_entry->collision_domain = -1;
        }

        if (tb[CLIENT_TABLE_BANDWIDTH]) {
            ap_entry->bandwidth = blobmsg_get_u32(tb[CLIENT_TABLE_BANDWIDTH]);
        }
        else {
            ap_entry->bandwidth = -1;
        }
#endif

        if (tb[CLIENT_TABLE_WEIGHT]) {
            ap_entry->ap_weight = blobmsg_get_u32(tb[CLIENT_TABLE_WEIGHT]);
        }
        else {
            ap_entry->ap_weight = 0;
        }


        ap_entry->op_class = ap_entry->channel = 0;
        if (tb[CLIENT_TABLE_NEIGHBOR]) {
            // Copy part of report that we have space for, and discard remainder
            strncpy(ap_entry->neighbor_report, blobmsg_get_string(tb[CLIENT_TABLE_NEIGHBOR]), NEIGHBOR_REPORT_LEN);
            ap_entry->neighbor_report[NEIGHBOR_REPORT_LEN] = '\0';
            sscanf(ap_entry->neighbor_report + NR_OP_CLASS, "%2x%2x", &ap_entry->op_class, &ap_entry->channel);

            int nrl = strlen(ap_entry->neighbor_report);
            if (nrl == NEIGHBOR_REPORT_LEN)
                dawnlog_warning("Neighbor Report possibly truncated - hex length of %d\n", nrl);
            else
                dawnlog_debug("Neighbor Report - hex length of %d\n", nrl);
        }
        else {
            ap_entry->neighbor_report[0] = '\0';
        }

        if (tb[CLIENT_TABLE_IFACE]) {
            strcpy(ap_entry->iface, blobmsg_get_string(tb[CLIENT_TABLE_IFACE]));
        }
        else {
            ap_entry->iface[0] = '\0';
        }

        if (tb[CLIENT_TABLE_HOSTNAME]) {
            strcpy(ap_entry->hostname, blobmsg_get_string(tb[CLIENT_TABLE_HOSTNAME]));
        }
        else {
            ap_entry->hostname[0] = '\0';
        }

        // Only now that the AP part is complete, store the stations
        time_t list_time = time(0);

        ap_entry->station_count = dump_client_table(blobmsg_data(tb[CLIENT_TABLE]), blobmsg_data_len(tb[CLIENT_TABLE]),
            blobmsg_data(tb[CLIENT_TABLE_BSSID]), blobmsg_get_u32(tb[CLIENT_TABLE_FREQ]),
            tb[CLIENT_TABLE_HT] ? blobmsg_get_u8(tb[CLIENT_TABLE_HT]) : 0,
            tb[CLIENT_TABLE_VHT] ? blobmsg_get_u8(tb[CLIENT_TABLE_VHT]) : 0);

        // The list is complete.  A client that left with an FT roam is not
        // reported as deauthenticated, it is just no longer in the list.
        dawn_mutex_lock(&client_array_mutex);
        remove_stale_client_entries(bssid, list_time);
        dawn_mutex_unlock(&client_array_mutex);

        insert_to_ap_array(ap_entry, time(0));
    }
    return 0;
}

enum {
    UCI_CONFIG_VERSION,
    UCI_TABLE_METRIC,
    UCI_TABLE_TIMES,
    __UCI_TABLE_MAX
};

enum {
    UCI_MIN_PROBE_COUNT,
    UCI_BANDWIDTH_THRESHOLD,
    UCI_USE_STATION_COUNT,
    UCI_MAX_STATION_DIFF,
    UCI_EVAL_PROBE_REQ,
    UCI_EVAL_AUTH_REQ,
    UCI_EVAL_ASSOC_REQ,
    UCI_KICKING,
    UCI_KICKING_THRESHOLD,
    UCI_DENY_AUTH_REASON,
    UCI_DENY_ASSOC_REASON,
    UCI_USE_DRIVER_RECOG,
    UCI_MIN_NUMBER_TO_KICK,
    UCI_MAX_KICK_REQUESTS,
    UCI_MAX_BEACON_REFUSALS,
    UCI_CHAN_UTIL_AVG_PERIOD,
    UCI_SET_HOSTAPD_NR,
    UCI_DURATION,
    UCI_DISASSOCIATION_IMMINENT,
    UCI_DISASSOCIATION_TIMER,
    UCI_VALIDITY_PERIOD,
    UCI_RRM_MODE,
    UCI_BAND_METRICS,
    __UCI_METRIC_MAX
};

enum {
    UCI_BAND,
    UCI_INITIAL_SCORE,
    UCI_AP_WEIGHT,
    UCI_HT_SUPPORT,
    UCI_VHT_SUPPORT,
    UCI_NO_HT_SUPPORT,
    UCI_NO_VHT_SUPPORT,
    UCI_RSSI,
    UCI_LOW_RSSI,
    UCI_CHAN_UTIL,
    UCI_MAX_CHAN_UTIL,
    UCI_RSSI_VAL,
    UCI_LOW_RSSI_VAL,
    UCI_CHAN_UTIL_VAL,
    UCI_MAX_CHAN_UTIL_VAL,
    UCI_RSSI_WEIGHT,
    UCI_RSSI_CENTER,
    __UCI_BAND_METRIC_MAX
};

enum {
    UCI_UPDATE_CLIENT,
    UCI_DENIED_REQ_THRESHOLD,
    UCI_REMOVE_CLIENT,
    UCI_REMOVE_PROBE,
    UCI_REMOVE_AP,
    UCI_UPDATE_HOSTAPD,
    UCI_UPDATE_TCP_CON,
    UCI_UPDATE_CHAN_UTIL,
    UCI_UPDATE_BEACON_REPORTS,
    UCI_CON_TIMEOUT,
    UCI_REMOVE_KICK_REQUEST,
    UCI_REMOVE_BEACON_REFUSAL,
    __UCI_TIMES_MAX,
};

static const struct blobmsg_policy uci_table_policy[__UCI_TABLE_MAX] = {
        [UCI_CONFIG_VERSION] = {.name = "version", .type = BLOBMSG_TYPE_STRING},
        [UCI_TABLE_METRIC] = {.name = "metric", .type = BLOBMSG_TYPE_TABLE},
        [UCI_TABLE_TIMES] = {.name = "times", .type = BLOBMSG_TYPE_TABLE}
};

static const struct blobmsg_policy uci_metric_policy[__UCI_METRIC_MAX] = {
        [UCI_MIN_PROBE_COUNT] = {.name = "min_probe_count", .type = BLOBMSG_TYPE_INT32},
        [UCI_BANDWIDTH_THRESHOLD] = {.name = "bandwidth_threshold", .type = BLOBMSG_TYPE_INT32},
        [UCI_USE_STATION_COUNT] = {.name = "use_station_count", .type = BLOBMSG_TYPE_INT32},
        [UCI_MAX_STATION_DIFF] = {.name = "max_station_diff", .type = BLOBMSG_TYPE_INT32},
        [UCI_EVAL_PROBE_REQ] = {.name = "eval_probe_req", .type = BLOBMSG_TYPE_INT32},
        [UCI_EVAL_AUTH_REQ] = {.name = "eval_auth_req", .type = BLOBMSG_TYPE_INT32},
        [UCI_EVAL_ASSOC_REQ] = {.name = "eval_assoc_req", .type = BLOBMSG_TYPE_INT32},
        [UCI_KICKING] = {.name = "kicking", .type = BLOBMSG_TYPE_INT32},
        [UCI_KICKING_THRESHOLD] = {.name = "kicking_threshold", .type = BLOBMSG_TYPE_INT32},
        [UCI_DENY_AUTH_REASON] = {.name = "deny_auth_reason", .type = BLOBMSG_TYPE_INT32},
        [UCI_DENY_ASSOC_REASON] = {.name = "deny_assoc_reason", .type = BLOBMSG_TYPE_INT32},
        [UCI_MIN_NUMBER_TO_KICK] = {.name = "min_number_to_kick", .type = BLOBMSG_TYPE_INT32},
        [UCI_MAX_KICK_REQUESTS] = {.name = "max_kick_requests", .type = BLOBMSG_TYPE_INT32},
        [UCI_MAX_BEACON_REFUSALS] = {.name = "max_beacon_refusals", .type = BLOBMSG_TYPE_INT32},
        [UCI_CHAN_UTIL_AVG_PERIOD] = {.name = "chan_util_avg_period", .type = BLOBMSG_TYPE_INT32},
        [UCI_SET_HOSTAPD_NR] = {.name = "set_hostapd_nr", .type = BLOBMSG_TYPE_INT32},
        [UCI_DURATION] = {.name = "duration", .type = BLOBMSG_TYPE_INT32},
        [UCI_DISASSOCIATION_IMMINENT] = {.name = "disassociation_imminent", .type = BLOBMSG_TYPE_INT32},
        [UCI_DISASSOCIATION_TIMER] = {.name = "disassociation_timer", .type = BLOBMSG_TYPE_INT32},
        [UCI_VALIDITY_PERIOD] = {.name = "validity_period", .type = BLOBMSG_TYPE_INT32},
        [UCI_RRM_MODE] = {.name = "rrm_mode", .type = BLOBMSG_TYPE_STRING},
        [UCI_BAND_METRICS] = {.name = "band_metrics", .type = BLOBMSG_TYPE_TABLE},
};

static const struct blobmsg_policy uci_band_metric_policy[__UCI_METRIC_MAX] = {
        [UCI_INITIAL_SCORE] = {.name = "initial_score", .type = BLOBMSG_TYPE_INT32},
        [UCI_HT_SUPPORT] = {.name = "ht_support", .type = BLOBMSG_TYPE_INT32},
        [UCI_VHT_SUPPORT] = {.name = "vht_support", .type = BLOBMSG_TYPE_INT32},
        [UCI_NO_HT_SUPPORT] = {.name = "no_ht_support", .type = BLOBMSG_TYPE_INT32},
        [UCI_NO_VHT_SUPPORT] = {.name = "no_vht_support", .type = BLOBMSG_TYPE_INT32},
        [UCI_RSSI] = {.name = "rssi", .type = BLOBMSG_TYPE_INT32},
        [UCI_RSSI_VAL] = {.name = "rssi_val", .type = BLOBMSG_TYPE_INT32},
        [UCI_LOW_RSSI] = {.name = "low_rssi", .type = BLOBMSG_TYPE_INT32},
        [UCI_LOW_RSSI_VAL] = {.name = "low_rssi_val", .type = BLOBMSG_TYPE_INT32},
        [UCI_CHAN_UTIL] = {.name = "chan_util", .type = BLOBMSG_TYPE_INT32},
        [UCI_MAX_CHAN_UTIL] = {.name = "max_chan_util", .type = BLOBMSG_TYPE_INT32},
        [UCI_CHAN_UTIL_VAL] = {.name = "chan_util_val", .type = BLOBMSG_TYPE_INT32},
        [UCI_MAX_CHAN_UTIL_VAL] = {.name = "max_chan_util_val", .type = BLOBMSG_TYPE_INT32},
        [UCI_RSSI_WEIGHT] = {.name = "rssi_weight", .type = BLOBMSG_TYPE_INT32},
        [UCI_RSSI_CENTER] = {.name = "rssi_center", .type = BLOBMSG_TYPE_INT32},
};

static const struct blobmsg_policy uci_times_policy[__UCI_TIMES_MAX] = {
        [UCI_UPDATE_CLIENT] = {.name = "update_client", .type = BLOBMSG_TYPE_INT32},
        [UCI_DENIED_REQ_THRESHOLD] = {.name = "denied_req_threshold", .type = BLOBMSG_TYPE_INT32},
        [UCI_REMOVE_CLIENT] = {.name = "remove_client", .type = BLOBMSG_TYPE_INT32},
        [UCI_REMOVE_PROBE] = {.name = "remove_probe", .type = BLOBMSG_TYPE_INT32},
        [UCI_REMOVE_AP] = {.name = "remove_ap", .type = BLOBMSG_TYPE_INT32},
        [UCI_UPDATE_HOSTAPD] = {.name = "update_hostapd", .type = BLOBMSG_TYPE_INT32},
        [UCI_UPDATE_TCP_CON] = {.name = "update_tcp_con", .type = BLOBMSG_TYPE_INT32},
        [UCI_UPDATE_CHAN_UTIL] = {.name = "update_chan_util", .type = BLOBMSG_TYPE_INT32},
        [UCI_UPDATE_BEACON_REPORTS] = {.name = "update_beacon_reports", .type = BLOBMSG_TYPE_INT32},
        [UCI_CON_TIMEOUT] = {.name = "con_timeout", .type = BLOBMSG_TYPE_INT32},
        [UCI_REMOVE_KICK_REQUEST] = {.name = "remove_kick_request", .type = BLOBMSG_TYPE_INT32},
        [UCI_REMOVE_BEACON_REFUSAL] = {.name = "remove_beacon_refusal", .type = BLOBMSG_TYPE_INT32},
};

// Format a UCI command and apply it.  A command that does not fit is not
// applied: a truncated one could set a different option or value.
static void uci_set_fmt(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
static void uci_set_fmt(const char* fmt, ...)
{
    char cmd_buffer[1024];
    va_list ap;

    va_start(ap, fmt);
    int len = vsnprintf(cmd_buffer, sizeof(cmd_buffer), fmt, ap);
    va_end(ap);

    if (len < 0 || len >= (int)sizeof(cmd_buffer)) {
        dawnlog_error("UCI command too long, not applied: %s\n", fmt);
        return;
    }

    uci_set_network(cmd_buffer);
}

static void set_uci_item(char* m, struct blob_attr* a)
{
    if (!a)
    {
        dawnlog_trace("%s had NULL source!", m);
    }
    else
    {
        uci_set_fmt(m, blobmsg_get_u32(a));
    }
}

// True if every option of the policy is present in tb.  The options whose
// indexes are in optional, a list which -1 ends, may be missing.
static bool uci_all_present(const struct blobmsg_policy *policy, struct blob_attr **tb, int n, const int *optional)
{
    for (int i = 0; i < n; i++) {
        const int *o = optional;

        if (!policy[i].name || tb[i])
            continue;

        while (*o != -1 && *o != i)
            o++;

        if (*o == -1)
            return false;
    }

    return true;
}

// Check that a config message is complete, so that it can be rejected
// before anything is written
static bool uci_config_complete(struct blob_attr **tb)
{
    struct blob_attr* tb_metric[__UCI_METRIC_MAX];
    struct blob_attr *tb_band_metric[__UCI_BAND_METRIC_MAX], *attr;
    static const int band_metric_optional[] = { -1 };

    if (!tb[UCI_TABLE_METRIC] || !tb[UCI_TABLE_TIMES])
        return false;

    blobmsg_parse(uci_metric_policy, __UCI_METRIC_MAX, tb_metric, blobmsg_data(tb[UCI_TABLE_METRIC]), blobmsg_len(tb[UCI_TABLE_METRIC]));
    // An older DAWN instance does not send these
    static const int metric_optional[] = { UCI_MAX_KICK_REQUESTS, UCI_MAX_BEACON_REFUSALS,
                                           UCI_DISASSOCIATION_IMMINENT, UCI_DISASSOCIATION_TIMER,
                                           UCI_VALIDITY_PERIOD, -1 };
    if (!uci_all_present(uci_metric_policy, tb_metric, __UCI_METRIC_MAX, metric_optional))
        return false;

    int band_len = blobmsg_len(tb_metric[UCI_BAND_METRICS]);
    struct blob_attr *band_data = blobmsg_data(tb_metric[UCI_BAND_METRICS]);
    __blob_for_each_attr(attr, band_data, band_len) {
        if (blobmsg_type(attr) != BLOBMSG_TYPE_TABLE)
            return false;

        blobmsg_parse(uci_band_metric_policy, __UCI_BAND_METRIC_MAX, tb_band_metric,
                blobmsg_data(attr), blobmsg_len(attr));
        if (!uci_all_present(uci_band_metric_policy, tb_band_metric, __UCI_BAND_METRIC_MAX, band_metric_optional))
            return false;
    }

    return true;
}

static int handle_uci_config(struct blob_attr* msg) {

    dawnlog_debug_func("Entering...");

    struct blob_attr* tb[__UCI_TABLE_MAX];
    blobmsg_parse(uci_table_policy, __UCI_TABLE_MAX, tb, blob_data(msg), blob_len(msg));

    const char *version_string = blobmsg_get_string(tb[UCI_CONFIG_VERSION]);
    if (version_string == NULL || strcmp(version_string, DAWN_CONFIG_VERSION)) {
        dawnlog_warning("Ignoring network config message with incompatible version string '%s'.\n",
                version_string ? : "");
        return -1;
    }

    if (!uci_config_complete(tb)) {
        dawnlog_warning("Ignoring incomplete network config message.\n");
        return -1;
    }

    struct blob_attr* tb_metric[__UCI_METRIC_MAX];
    blobmsg_parse(uci_metric_policy, __UCI_METRIC_MAX, tb_metric, blobmsg_data(tb[UCI_TABLE_METRIC]), blobmsg_len(tb[UCI_TABLE_METRIC]));

    // rrm_mode is the only string option: up to three of P, A and T (B being
    // an alias of T); parse_rrm_mode() ignores repeated ones
    const char *rrm_mode = blobmsg_get_string(tb_metric[UCI_RRM_MODE]);
    size_t rrm_mode_len = strlen(rrm_mode);
    if (rrm_mode_len > __RRM_BEACON_RQST_MODE_MAX || strspn(rrm_mode, "PpAaTtBb") != rrm_mode_len) {
        dawnlog_warning("Ignoring network config message with invalid rrm_mode.\n");
        return -1;
    }

    uci_set_fmt("%s", "dawn.global=metric");

    uci_set_fmt("dawn.global.min_probe_count=%d", blobmsg_get_u32(tb_metric[UCI_MIN_PROBE_COUNT]));

    uci_set_fmt("dawn.global.bandwidth_threshold=%d", blobmsg_get_u32(tb_metric[UCI_BANDWIDTH_THRESHOLD]));

    uci_set_fmt("dawn.global.use_station_count=%d", blobmsg_get_u32(tb_metric[UCI_USE_STATION_COUNT]));

    uci_set_fmt("dawn.global.max_station_diff=%d", blobmsg_get_u32(tb_metric[UCI_MAX_STATION_DIFF]));

    uci_set_fmt("dawn.global.eval_probe_req=%d", blobmsg_get_u32(tb_metric[UCI_EVAL_PROBE_REQ]));

    uci_set_fmt("dawn.global.eval_auth_req=%d", blobmsg_get_u32(tb_metric[UCI_EVAL_AUTH_REQ]));

    uci_set_fmt("dawn.global.eval_assoc_req=%d", blobmsg_get_u32(tb_metric[UCI_EVAL_ASSOC_REQ]));

    uci_set_fmt("dawn.global.kicking=%d", blobmsg_get_u32(tb_metric[UCI_KICKING]));

    uci_set_fmt("dawn.global.kicking_threshold=%d", blobmsg_get_u32(tb_metric[UCI_KICKING_THRESHOLD]));

    uci_set_fmt("dawn.global.deny_auth_reason=%d", blobmsg_get_u32(tb_metric[UCI_DENY_AUTH_REASON]));

    uci_set_fmt("dawn.global.deny_assoc_reason=%d", blobmsg_get_u32(tb_metric[UCI_DENY_ASSOC_REASON]));

    uci_set_fmt("dawn.global.min_number_to_kick=%d", blobmsg_get_u32(tb_metric[UCI_MIN_NUMBER_TO_KICK]));

    // An older DAWN instance does not send this
    if (tb_metric[UCI_MAX_KICK_REQUESTS])
        uci_set_fmt("dawn.global.max_kick_requests=%d", blobmsg_get_u32(tb_metric[UCI_MAX_KICK_REQUESTS]));

    if (tb_metric[UCI_MAX_BEACON_REFUSALS])
        uci_set_fmt("dawn.global.max_beacon_refusals=%d", blobmsg_get_u32(tb_metric[UCI_MAX_BEACON_REFUSALS]));

    uci_set_fmt("dawn.global.chan_util_avg_period=%d", blobmsg_get_u32(tb_metric[UCI_CHAN_UTIL_AVG_PERIOD]));

    uci_set_fmt("dawn.global.set_hostapd_nr=%d", blobmsg_get_u32(tb_metric[UCI_SET_HOSTAPD_NR]));

    uci_set_fmt("dawn.global.duration=%d", blobmsg_get_u32(tb_metric[UCI_DURATION]));

    // Older DAWN instances do not send these
    if (tb_metric[UCI_DISASSOCIATION_IMMINENT])
        uci_set_fmt("dawn.global.disassociation_imminent=%d", blobmsg_get_u32(tb_metric[UCI_DISASSOCIATION_IMMINENT]));

    if (tb_metric[UCI_DISASSOCIATION_TIMER])
        uci_set_fmt("dawn.global.disassociation_timer=%d", blobmsg_get_u32(tb_metric[UCI_DISASSOCIATION_TIMER]));

    if (tb_metric[UCI_VALIDITY_PERIOD])
        uci_set_fmt("dawn.global.validity_period=%d", blobmsg_get_u32(tb_metric[UCI_VALIDITY_PERIOD]));

    uci_set_fmt("dawn.global.rrm_mode=%s", rrm_mode);

    struct blob_attr *tb_band_metric[__UCI_BAND_METRIC_MAX], *attr;
    int band_len = blobmsg_len(tb_metric[UCI_BAND_METRICS]);
    struct blob_attr *band_data = blobmsg_data(tb_metric[UCI_BAND_METRICS]);
    __blob_for_each_attr(attr, band_data, band_len) {
        struct blobmsg_hdr *hdr = blob_data(attr);
        const char *band_name = (const char *)hdr->name;
        int band;

        blobmsg_parse(uci_band_metric_policy, __UCI_BAND_METRIC_MAX, tb_band_metric,
                blobmsg_data(attr), blobmsg_len(attr));

        for (band = 0; band < __DAWN_BAND_MAX; band++) {
            if (!strcmp(band_name, band_config_name[band]))
                break;
        }
        if (band == __DAWN_BAND_MAX) {
            dawnlog_warning("handle_uci_config: unknown band '%s'.\n", band_name);
            continue;  // Should we write the metrics of an unknown band to the config file?
        }

        uci_set_fmt("dawn.%s=metric", band_name);

        uci_set_fmt("dawn.%s.initial_score=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_INITIAL_SCORE]));

        uci_set_fmt("dawn.%s.ht_support=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_HT_SUPPORT]));

        uci_set_fmt("dawn.%s.vht_support=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_VHT_SUPPORT]));

        uci_set_fmt("dawn.%s.no_ht_support=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_NO_HT_SUPPORT]));

        uci_set_fmt("dawn.%s.no_vht_support=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_NO_VHT_SUPPORT]));

        uci_set_fmt("dawn.%s.rssi=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_RSSI]));

        uci_set_fmt("dawn.%s.rssi_val=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_RSSI_VAL]));

        uci_set_fmt("dawn.%s.low_rssi_val=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_LOW_RSSI_VAL]));

        uci_set_fmt("dawn.%s.low_rssi=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_LOW_RSSI]));

        uci_set_fmt("dawn.%s.chan_util=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_CHAN_UTIL]));

        uci_set_fmt("dawn.%s.chan_util_val=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_CHAN_UTIL_VAL]));

        uci_set_fmt("dawn.%s.max_chan_util=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_MAX_CHAN_UTIL]));

        uci_set_fmt("dawn.%s.max_chan_util_val=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_MAX_CHAN_UTIL_VAL]));

        uci_set_fmt("dawn.%s.rssi_weight=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_RSSI_WEIGHT]));

        uci_set_fmt("dawn.%s.rssi_center=%d", band_name, blobmsg_get_u32(tb_band_metric[UCI_RSSI_CENTER]));
    }

    struct blob_attr* tb_times[__UCI_TIMES_MAX];
    blobmsg_parse(uci_times_policy, __UCI_TIMES_MAX, tb_times, blobmsg_data(tb[UCI_TABLE_TIMES]), blobmsg_len(tb[UCI_TABLE_TIMES]));

    uci_set_fmt("dawn.times");

    set_uci_item("dawn.@times[0].update_client=%d", tb_times[UCI_UPDATE_CLIENT]);

    set_uci_item("dawn.@times[0].remove_client=%d", tb_times[UCI_REMOVE_CLIENT]);

    set_uci_item("dawn.@times[0].remove_probe=%d", tb_times[UCI_REMOVE_PROBE]);

    set_uci_item("dawn.@times[0].remove_ap=%d", tb_times[UCI_REMOVE_AP]);

    set_uci_item("dawn.@times[0].denied_req_threshold=%d", tb_times[UCI_DENIED_REQ_THRESHOLD]);

    set_uci_item("dawn.@times[0].update_hostapd=%d", tb_times[UCI_UPDATE_HOSTAPD]);

    set_uci_item("dawn.@times[0].update_tcp_con=%d", tb_times[UCI_UPDATE_TCP_CON]);

    set_uci_item("dawn.@times[0].update_chan_util=%d", tb_times[UCI_UPDATE_CHAN_UTIL]);

    set_uci_item("dawn.@times[0].update_beacon_reports=%d", tb_times[UCI_UPDATE_BEACON_REPORTS]);

    set_uci_item("dawn.@times[0].con_timeout=%d", tb_times[UCI_CON_TIMEOUT]);

    // An older DAWN instance does not send this
    set_uci_item("dawn.@times[0].remove_kick_request=%d", tb_times[UCI_REMOVE_KICK_REQUEST]);

    set_uci_item("dawn.@times[0].remove_beacon_refusal=%d", tb_times[UCI_REMOVE_BEACON_REFUSAL]);

    uci_reset();
    dawn_metric = uci_get_dawn_metric();
    timeout_config = uci_get_time_config();

    return 0;
}

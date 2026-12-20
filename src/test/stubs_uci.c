// Host test stubs for the functions of dawn_uci.c that msghandler.c calls.
// uci_set_network() only counts, so a test can see how many config writes a
// message would cause.

#include "datastorage.h"
#include "dawn_uci.h"
#include "stubs.h"

struct probe_metric_s uci_get_dawn_metric()
{
    struct probe_metric_s m = { 0 };
    return m;
}

struct time_config_s uci_get_time_config()
{
    struct time_config_s t = { 0 };
    return t;
}

int uci_reset()
{
    return 0;
}

int uci_set_network(char* uci_cmd)
{
    stub_counts.uci_set_network++;
    return 0;
}

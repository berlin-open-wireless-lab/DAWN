// Feed one sync message, exactly as a peer would send it, to
// handle_network_msg() and check what ends up in the tables.
//
// Usage: test_msg <message file> [expectation...]
//
// Expectations:
//   aps=N clients=N probes=N   number of entries in each table
//   uci_sets=N                 number of uci_set_network() calls
//   rrm=N                      rrm_enabled_capa of the first client entry
//
// Every string field of every AP and client entry must be NUL terminated
// inside its array; that is always checked.  The exit status is 0 when all
// checks pass and 1 otherwise.  Memory errors are left to the sanitizers.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "datastorage.h"
#include "msghandler.h"
#include "stubs.h"

static int failures = 0;

static void check(int ok, const char *what)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        failures++;
}

static int terminated(const char *s, size_t len)
{
    return memchr(s, '\0', len) != NULL;
}

static char *read_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return NULL;
    }

    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);

    char *buf = malloc(n + 1);
    if (!buf || fread(buf, 1, n, f) != (size_t)n) {
        fclose(f);
        free(buf);
        return NULL;
    }

    buf[n] = '\0';
    fclose(f);
    return buf;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <message file> [expectation...]\n", argv[0]);
        return 2;
    }

    char *msg = read_file(argv[1]);
    if (!msg)
        return 2;

    init_mutex();
    dawnlog_dest(DAWNLOG_DEST_STDIO);

    int ret = handle_network_msg(msg);
    free(msg);

    int aps = 0, clients = 0, probes = 0;
    char what[128];

    for (ap *a = ap_set; a; a = a->next_ap) {
        aps++;
        snprintf(what, sizeof(what), "AP %d strings terminated", aps);
        check(terminated((char *)a->ssid, sizeof(a->ssid)) &&
              terminated(a->neighbor_report, sizeof(a->neighbor_report)) &&
              terminated(a->iface, sizeof(a->iface)) &&
              terminated(a->hostname, sizeof(a->hostname)), what);
    }

    for (client *c = client_set_bc; c; c = c->next_entry_bc) {
        clients++;
        snprintf(what, sizeof(what), "client %d signature terminated", clients);
        check(terminated(c->signature, sizeof(c->signature)), what);
    }

    for (probe_entry *p = probe_set.first_probe; p; p = p->next_probe)
        probes++;

    printf("handle_network_msg()=%d aps=%d clients=%d probes=%d uci_sets=%d\n",
           ret, aps, clients, probes, stub_counts.uci_set_network);

    for (int i = 2; i < argc; i++) {
        char key[32];
        long expected;
        long actual;

        if (sscanf(argv[i], "%31[a-z_]=%li", key, &expected) != 2) {
            fprintf(stderr, "bad expectation '%s'\n", argv[i]);
            return 2;
        }

        if (!strcmp(key, "aps"))
            actual = aps;
        else if (!strcmp(key, "clients"))
            actual = clients;
        else if (!strcmp(key, "probes"))
            actual = probes;
        else if (!strcmp(key, "uci_sets"))
            actual = stub_counts.uci_set_network;
        else if (!strcmp(key, "rrm"))
            actual = client_set_bc ? client_set_bc->rrm_enabled_capa : -1;
        else {
            fprintf(stderr, "unknown expectation '%s'\n", key);
            return 2;
        }

        snprintf(what, sizeof(what), "%s=%ld (got %ld)", key, expected, actual);
        check(actual == expected, what);
    }

    return failures ? 1 : 0;
}

// Small unit tests that do not fit the message or transport harnesses.
//
// Usage: test_unit <test>   (see the table at the end)
// Prints PASS or FAIL and exits 0 on PASS.

#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>
#include <gcrypt.h>

#include <libubox/blobmsg.h>

#include "crypto.h"
#include "datastorage.h"
#include "memory_utils.h"
#include "msghandler.h"
#include "utils.h"

static const char key[] = "Niiiiiiiiiiiiiik";

static int result(int ok, const char *what)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    return ok ? 0 : 1;
}

// The padding of an encrypted message must be zeros, not whatever follows
// the message in memory
static int crypto_pad(void)
{
    char msg[32];
    int len = 0;

    memset(msg, 'X', sizeof(msg));
    memcpy(msg, "abc", 4);

    gcrypt_init();
    gcrypt_set_key_and_iv(key, key);
    char *enc = gcrypt_encrypt_msg(msg, 4, &len);
    if (!enc || len != 16)
        return result(0, "crypto-pad: encrypt failed");

    // Decrypt independently of crypto.c to see all 16 bytes
    gcry_cipher_hd_t hd;
    unsigned char plain[16];
    gcry_cipher_open(&hd, GCRY_CIPHER_AES128, GCRY_CIPHER_MODE_ECB, 0);
    gcry_cipher_setkey(hd, key, 16);
    gcry_cipher_decrypt(hd, plain, sizeof(plain), enc, 16);
    gcry_cipher_close(hd);
    dawn_free(enc);

    int zeros = 1;
    for (int i = 4; i < 16; i++)
        zeros &= plain[i] == 0;

    return result(!memcmp(plain, "abc", 4) && zeros, "crypto-pad: padding is zeros");
}

// Probe entries must not carry uninitialised fields, which are sent to
// peers or evaluated later.  AddressSanitizer fills new allocations with
// 0xbe, so leftovers show up as non-zero.
static int probe_fields_zero(probe_entry *p)
{
    return mac_is_equal_bb(p->target_addr, dawn_mac_null) &&
           p->max_supp_datarate == 0 && p->min_supp_datarate == 0 && p->deny_counter == 0;
}

static int probe_zeroed(void)
{
    init_mutex();

    // A synthetic entry from the station's RSSI
    ap a = { .freq = 5180 };
    struct dawn_mac client = { .u8 = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 } };

    a.bssid_addr.u8[5] = 1;
    pthread_mutex_lock(&probe_array_mutex);
    probe_entry *p = probe_array_update_rssi(client, &a, -60, false);
    int rssi_ok = p && probe_fields_zero(p);
    pthread_mutex_unlock(&probe_array_mutex);

    // A probe request from hostapd or a peer
    struct blob_buf b = { 0 };
    blob_buf_init(&b, 0);
    blobmsg_add_string(&b, "bssid", "AA:BB:CC:DD:EE:01");
    blobmsg_add_string(&b, "address", "11:22:33:44:55:66");
    blobmsg_add_string(&b, "target", "AA:BB:CC:DD:EE:01");
    p = parse_to_probe_req(b.head);
    int probe_ok = p && p->max_supp_datarate == 0 && p->min_supp_datarate == 0 && p->deny_counter == 0;
    dawn_free(p);
    blob_buf_free(&b);

    printf("from RSSI: %s, from PROBE: %s\n", rssi_ok ? "zeroed" : "NOT zeroed", probe_ok ? "zeroed" : "NOT zeroed");
    return result(rssi_ok && probe_ok, "probe-zeroed: new probe entries are zeroed");
}

// The memory audit list is used by the main thread and the UDP receiver
// thread.  Only meaningful in a build with DAWN_MEMORY_AUDITING; run it with
// ThreadSanitizer.
static void *audit_worker(void *arg)
{
    for (int i = 0; i < 20000; i++)
        dawn_free(dawn_malloc(32));
    return NULL;
}

static int audit_threads(void)
{
    pthread_t t1, t2;

    pthread_create(&t1, NULL, audit_worker, NULL);
    pthread_create(&t2, NULL, audit_worker, NULL);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);

#ifdef DAWN_MEMORY_AUDITING
    return result(1, "audit-threads: two threads allocating through the audit");
#else
    return result(1, "audit-threads: audit not compiled in, nothing to check");
#endif
}

// SIGHUP runs the audit in a signal handler, which can interrupt the thread
// while it holds the audit lock.  The audit must not wait for that lock.
// Calling the audit from a signal handler is not async-signal-safe, which
// ThreadSanitizer reports, so the test does not run under it.
#if defined(__SANITIZE_THREAD__)
static int audit_signal(void)
{
    return result(1, "audit-signal: skipped under ThreadSanitizer");
}
#else
static volatile sig_atomic_t audits = 0;
static volatile sig_atomic_t audit_done = 0;

static void audit_sig(int sig)
{
    dawn_memory_audit();
    audits++;
}

static void *audit_watchdog(void *arg)
{
    for (int i = 0; i < 100 && !audit_done; i++)
        usleep(50000);
    if (!audit_done) {
        // The allocating thread hangs in the handler
        const char msg[] = "FAIL audit-signal: hangs in the SIGHUP audit\n";
        if (write(*(int *)arg, msg, sizeof(msg) - 1) < 0)
            _exit(1);
        _exit(1);
    }
    return NULL;
}

static int audit_signal(void)
{
    // Keep the audit output out of the log
    fflush(stdout);
    fflush(stderr);
    int out = dup(1), err = dup(2), null = open("/dev/null", O_WRONLY);
    dup2(null, 1);
    dup2(null, 2);

    sigset_t alrm;
    sigemptyset(&alrm);
    sigaddset(&alrm, SIGALRM);
    pthread_t w;
    pthread_sigmask(SIG_BLOCK, &alrm, NULL);
    pthread_create(&w, NULL, audit_watchdog, &out);
    pthread_sigmask(SIG_UNBLOCK, &alrm, NULL);

    signal(SIGALRM, audit_sig);
    struct itimerval it = { .it_interval = { 0, 500 }, .it_value = { 0, 500 } };
    setitimer(ITIMER_REAL, &it, NULL);

    while (audits < 1000)
        dawn_free(dawn_malloc(32));

    struct itimerval off = { { 0, 0 }, { 0, 0 } };
    setitimer(ITIMER_REAL, &off, NULL);
    audit_done = 1;
    pthread_join(w, NULL);

    fflush(stdout);
    fflush(stderr);
    dup2(out, 1);
    dup2(err, 2);
    close(null);

    return result(1, "audit-signal: 1000 audits from a signal handler while allocating");
}
#endif

// A missing MAC list is an empty list, not a reason to exit
static int macfile_missing(void)
{
    if (access("/tmp/dawn_mac_list", F_OK) == 0)
        return result(1, "macfile-missing: skipped, /tmp/dawn_mac_list exists");

    insert_macs_from_file();
    return result(mac_set == NULL, "macfile-missing: start without a MAC list");
}

static const struct {
    const char *name;
    int (*fn)(void);
} tests[] = {
    { "crypto-pad", crypto_pad },
    { "probe-zeroed", probe_zeroed },
    { "audit-threads", audit_threads },
    { "audit-signal", audit_signal },
    { "macfile-missing", macfile_missing },
};

int main(int argc, char **argv)
{
    dawnlog_dest(DAWNLOG_DEST_STDIO);

    for (size_t i = 0; argc > 1 && i < sizeof(tests) / sizeof(tests[0]); i++)
        if (!strcmp(argv[1], tests[i].name))
            return tests[i].fn();

    fprintf(stderr, "usage: %s <test>, tests:", argv[0]);
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
        fprintf(stderr, " %s", tests[i].name);
    fprintf(stderr, "\n");
    return 2;
}

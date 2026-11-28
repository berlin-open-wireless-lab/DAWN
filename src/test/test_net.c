// Loopback tests of the sync transports with the real networksocket.c,
// tcpsocket.c and crypto.c.
//
// UDP: the broadcast socket is bound to 127.0.0.1 and sends to the same
// address, so every send_string() comes back to the receiver thread of this
// process.  TCP: this process runs the sync server, a forked child plays the
// peer and writes raw frames.
//
// Usage: test_net <scenario> [args]   (see main() for the list)
// Prints PASS or FAIL and exits 0 on PASS.

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <libubox/uloop.h>

#include "datastorage.h"
#include "msghandler.h"
#include "networksocket.h"
#include "tcpsocket.h"
#include "crypto.h"
#include "utils.h"

struct network_config_s network_config;

// Replaces msghandler.c: record what the transport delivered.  strlen() makes
// a missing terminator visible to AddressSanitizer.
static pthread_mutex_t msg_mutex = PTHREAD_MUTEX_INITIALIZER;
static int msg_count = 0;
static char *msg_last = NULL;

int handle_network_msg(char *msg)
{
    size_t len = strlen(msg);

    pthread_mutex_lock(&msg_mutex);
    free(msg_last);
    msg_last = malloc(len + 1);
    memcpy(msg_last, msg, len + 1);
    msg_count++;
    pthread_mutex_unlock(&msg_mutex);

    return 0;
}

static int delivered(void)
{
    pthread_mutex_lock(&msg_mutex);
    int n = msg_count;
    pthread_mutex_unlock(&msg_mutex);
    return n;
}

// Wait up to one second for the receiver thread to deliver message number n
static int wait_for(int n)
{
    for (int i = 0; i < 100; i++) {
        if (delivered() >= n)
            return 1;
        usleep(10000);
    }
    return 0;
}

static int last_equals(const char *s)
{
    pthread_mutex_lock(&msg_mutex);
    int eq = msg_last && !strcmp(msg_last, s);
    pthread_mutex_unlock(&msg_mutex);
    return eq;
}

static size_t last_len(void)
{
    pthread_mutex_lock(&msg_mutex);
    size_t len = msg_last ? strlen(msg_last) : 0;
    pthread_mutex_unlock(&msg_mutex);
    return len;
}

static char *make_msg(int len, char fill)
{
    char *s = malloc(len + 1);
    memset(s, fill, len);
    s[0] = '{';
    s[len] = '\0';
    return s;
}

static int free_port(int type)
{
    struct sockaddr_in a = { .sin_family = AF_INET };
    socklen_t al = sizeof(a);
    int s = socket(AF_INET, type, 0);

    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (s < 0 || bind(s, (struct sockaddr *)&a, sizeof(a)) || getsockname(s, (struct sockaddr *)&a, &al)) {
        perror("free_port");
        exit(2);
    }
    close(s);
    return ntohs(a.sin_port);
}

static int result(int ok, const char *what)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    fflush(stdout);
    // The UDP receiver thread is still running, so do not run exit handlers
    _exit(ok ? 0 : 1);
}

static void crypto_setup(int enc)
{
    network_config.use_symm_enc = enc;
    gcrypt_init();
    gcrypt_set_key_and_iv("Niiiiiiiiiiiiiik", "Niiiiiiiiiiiiiik");
}

/*** UDP ***/

static int udp_port;

static void udp_setup(int enc)
{
    crypto_setup(enc);
    udp_port = free_port(SOCK_DGRAM);
    if (init_socket_runopts("127.0.0.1", udp_port, 0))
        exit(2);
}

static void udp_raw(const void *buf, size_t len)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(udp_port) };
    int s = socket(AF_INET, SOCK_DGRAM, 0);

    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    sendto(s, buf, len, 0, (struct sockaddr *)&a, sizeof(a));
    close(s);
}

// A long message followed by shorter ones: each must arrive intact
static void udp_stale(int enc)
{
    udp_setup(enc);

    char *m = make_msg(700, 'L');
    send_string(m, enc);
    free(m);
    wait_for(1);

    int ok = 0, sent = 0;
    for (int len = 20; len < 68; len++) {
        char *s = make_msg(len, 'a' + len % 26);
        int before = delivered();

        send_string(s, enc);
        sent++;
        if (wait_for(before + 1) && last_equals(s))
            ok++;
        free(s);
    }

    char what[96];
    snprintf(what, sizeof(what), "udp-stale enc=%d: %d of %d shorter messages intact after a long one", enc, ok, sent);
    result(ok == sent, what);
}

// An empty datagram must not stop the receiver
static void udp_zero(void)
{
    udp_setup(0);

    udp_raw("", 0);
    usleep(100000);

    int before = delivered();
    for (int i = 0; i < 5; i++) {
        char *s = make_msg(50, 'y');
        send_string(s, 0);
        free(s);
        wait_for(before + i + 1);
    }

    int got = delivered() - before;
    char what[96];
    snprintf(what, sizeof(what), "udp-zero: %d of 5 messages after an empty datagram", got);
    result(got == 5, what);
}

// A message of len bytes must arrive complete
static void udp_big(int len, int enc)
{
    udp_setup(enc);

    char *s = make_msg(len, 'B');
    send_string(s, enc);
    int ok = wait_for(1) && last_equals(s);
    free(s);

    char what[96];
    snprintf(what, sizeof(what), "udp-big enc=%d len=%d: received %zu bytes", enc, len, last_len());
    result(ok, what);
}

// Valid base64 that is not valid ciphertext must be dropped, and the
// receiver must keep going
static void udp_garbage(void)
{
    udp_setup(1);

    const char *g = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=";
    udp_raw(g, strlen(g));
    usleep(100000);

    int before = delivered();
    char *s = make_msg(40, 'g');
    send_string(s, 1);
    int ok = wait_for(before + 1) && last_equals(s);
    free(s);

    result(ok, "udp-garbage: message after an undecryptable datagram delivered");
}

// A failing sendto() must not end the process
static void udp_sendfail(void)
{
    udp_setup(0);

    char *huge = make_msg(70000, 'H');   // larger than any UDP datagram
    send_string(huge, 0);
    free(huge);

    char *s = make_msg(40, 's');
    send_string(s, 0);
    int ok = wait_for(1) && last_equals(s);
    free(s);

    result(ok, "udp-sendfail: process continues after sendto() fails");
}

/*** TCP ***/

static void stop_loop(struct uloop_timeout *t)
{
    uloop_end();
}

// The child connects, writes one frame and then reports whether the server
// closed the connection (0) or left it open (1); 2 is an error.
static int tcp_peer(int port, const char *frame, size_t len)
{
    usleep(100000);

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port) };
    int s = socket(AF_INET, SOCK_STREAM, 0);

    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    if (connect(s, (struct sockaddr *)&a, sizeof(a)))
        return 2;
    if (write(s, frame, len) != (ssize_t)len)
        return 2;

    struct pollfd p = { .fd = s, .events = POLLIN };
    char buf[64];

    while (poll(&p, 1, 600) == 1) {
        ssize_t r = read(s, buf, sizeof(buf));
        if (r == 0 || (r < 0 && errno == ECONNRESET))
            return 0;   // closed by the server
        if (r < 0)
            return 2;
        // ignore pings
    }

    return 1;           // still open
}

// Run the server while a child sends one frame.  Returns the child's verdict.
static int tcp_run(int enc, const char *frame, size_t len)
{
    crypto_setup(enc);
    network_config.tcp_local = 0;

    int port = free_port(SOCK_STREAM);
    char ip[] = "127.0.0.1";

    uloop_init();
    if (run_server(ip, port))
        exit(2);

    // The verdict comes back through a pipe: uloop reaps the child itself, so
    // its exit status is not available here
    int verdict_pipe[2];
    if (pipe(verdict_pipe))
        exit(2);

    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        char v = tcp_peer(port, frame, len);
        if (write(verdict_pipe[1], &v, 1) != 1)
            _exit(2);
        _exit(0);
    }
    close(verdict_pipe[1]);

    struct uloop_timeout t = { .cb = stop_loop };
    uloop_timeout_set(&t, 1000);
    uloop_run();

    char v = 2;
    if (read(verdict_pipe[0], &v, 1) != 1)
        v = 2;
    waitpid(pid, NULL, 0);
    return v;
}

static char *frame_alloc(const void *payload, uint32_t plen, size_t *flen)
{
    char *f = malloc(4 + plen);
    uint32_t l = htonl(4 + plen);

    memcpy(f, &l, 4);
    memcpy(f + 4, payload, plen);
    *flen = 4 + plen;
    return f;
}

// Plain frame whose payload has no terminator
static void tcp_unterminated(void)
{
    char payload[40];
    size_t flen;

    memset(payload, 'A', sizeof(payload));
    payload[0] = '{';

    char *f = frame_alloc(payload, sizeof(payload), &flen);
    int closed = tcp_run(0, f, flen);
    free(f);

    result(closed == 0, "tcp-unterminated: server closes the connection");
}

// Encrypted frame whose payload is not a whole number of cipher blocks
static void tcp_enc_short(void)
{
    char payload[20];
    size_t flen;

    memset(payload, 'E', sizeof(payload));

    char *f = frame_alloc(payload, sizeof(payload), &flen);
    int closed = tcp_run(1, f, flen);
    free(f);

    result(closed == 0, "tcp-enc-short: server closes the connection");
}

// A frame as send_tcp() builds it must be delivered and the connection kept
static void tcp_valid(int enc)
{
    const char *m = "{\"method\":\"probe\",\"data\":\"{}\"}";
    char *payload;
    int plen;
    size_t flen;

    crypto_setup(enc);
    if (enc) {
        payload = gcrypt_encrypt_msg((char *)m, strlen(m) + 1, &plen);
    } else {
        plen = strlen(m) + 1;
        payload = malloc(plen);
        memcpy(payload, m, plen);
    }

    char *f = frame_alloc(payload, plen, &flen);
    int open = tcp_run(enc, f, flen);
    free(f);

    char what[96];
    snprintf(what, sizeof(what), "tcp-valid enc=%d: delivered=%d connection %s", enc, delivered(),
             open == 1 ? "kept" : "closed");
    result(open == 1 && delivered() == 1 && last_equals(m), what);
}

// send_tcp() must not send a frame longer than the receiver accepts: the
// receiver would close the connection, and the next message would be lost
static void send_big_cb(struct uloop_timeout *t)
{
    char *huge = make_msg(300 * 1024, 'H');
    send_tcp(huge);
    free(huge);
    send_tcp("{\"after\":\"big\"}");
}

static void tcp_send_big(int enc)
{
    crypto_setup(enc);
    network_config.tcp_local = 0;

    int port = free_port(SOCK_STREAM);
    char ip[] = "127.0.0.1";

    uloop_init();
    if (run_server(ip, port) || add_tcp_connection(ip, port))
        exit(2);

    struct uloop_timeout send = { .cb = send_big_cb };
    struct uloop_timeout stop = { .cb = stop_loop };
    uloop_timeout_set(&send, 300);
    uloop_timeout_set(&stop, 1300);
    uloop_run();

    char what[96];
    snprintf(what, sizeof(what), "tcp-send-big enc=%d: delivered=%d, message after the big one %s", enc,
             delivered(), last_equals("{\"after\":\"big\"}") ? "arrived" : "lost");
    result(delivered() == 1 && last_equals("{\"after\":\"big\"}"), what);
}

int main(int argc, char **argv)
{
    const char *sc = argc > 1 ? argv[1] : "";
    int a2 = argc > 2 ? atoi(argv[2]) : 0;
    int a3 = argc > 3 ? atoi(argv[3]) : 0;

    dawnlog_dest(DAWNLOG_DEST_STDIO);
    if (getenv("DAWN_TEST_DEBUG"))
        dawnlog_minlevel(DAWNLOG_DEBUG);

    if (!strcmp(sc, "udp-stale"))
        udp_stale(a2);
    else if (!strcmp(sc, "udp-zero"))
        udp_zero();
    else if (!strcmp(sc, "udp-big"))
        udp_big(a2, a3);
    else if (!strcmp(sc, "udp-garbage"))
        udp_garbage();
    else if (!strcmp(sc, "udp-sendfail"))
        udp_sendfail();
    else if (!strcmp(sc, "tcp-unterminated"))
        tcp_unterminated();
    else if (!strcmp(sc, "tcp-enc-short"))
        tcp_enc_short();
    else if (!strcmp(sc, "tcp-valid"))
        tcp_valid(a2);
    else if (!strcmp(sc, "tcp-send-big"))
        tcp_send_big(a2);

    fprintf(stderr, "usage: %s udp-stale <enc> | udp-zero | udp-big <len> <enc> | udp-garbage |\n"
                    "       udp-sendfail | tcp-unterminated | tcp-enc-short | tcp-valid <enc> |\n"
                    "       tcp-send-big <enc>\n", argv[0]);
    return 2;
}

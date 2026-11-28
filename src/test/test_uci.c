// Tests of the config handling with the real dawn_uci.c and libuci.  The
// config lives in a temporary directory (see uci_confdir_wrap.c).
//
// Usage: test_uci <test> [path to dawn_host]   (see the table at the end)
// Prints PASS or FAIL and exits 0 on PASS.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

#include "datastorage.h"
#include "dawn_uci.h"
#include "utils.h"

static char confdir[] = "/tmp/dawn-test-uci.XXXXXX";
static char conffile[sizeof(confdir) + 8];

static int result(int ok, const char *what)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);

    unlink(conffile);
    rmdir(confdir);
    return ok ? 0 : 1;
}

static void setup(const char *config)
{
    if (!mkdtemp(confdir)) {
        perror("mkdtemp");
        exit(2);
    }
    snprintf(conffile, sizeof(conffile), "%s/dawn", confdir);
    setenv("DAWN_TEST_CONFDIR", confdir, 1);

    if (config) {
        FILE *f = fopen(conffile, "w");
        if (!f || fputs(config, f) < 0 || fclose(f)) {
            perror(conffile);
            exit(2);
        }
    }
}

// A reload that fails must keep the config that was loaded before
static int reset_missing(const char *unused)
{
    setup("config metric 'global'\n\toption kicking '2'\n");

    if (uci_init() < 0)
        return result(0, "reset-missing: initial load failed");

    int before = uci_get_dawn_metric().kicking;

    unlink(conffile);
    uci_reset();
    int after = uci_get_dawn_metric().kicking;

    printf("kicking before %d, after a failed reload %d\n", before, after);
    return result(before == 2 && after == 2, "reset-missing: failed reload keeps the config");
}

// The daemon must stop with an error, not crash, without a config
static int daemon_noconfig(const char *dawn_host)
{
    setup(NULL);

    if (!dawn_host)
        return result(0, "daemon-noconfig: no path to dawn_host given");

    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        // A sanitizer report also ends in exit status 1: make it different
        const char *vars[] = { "ASAN_OPTIONS", "UBSAN_OPTIONS" };
        for (int i = 0; i < 2; i++) {
            char opts[512];
            const char *old = getenv(vars[i]);
            snprintf(opts, sizeof(opts), "%s%sexitcode=99", old ? old : "", old ? ":" : "");
            setenv(vars[i], opts, 1);
        }

        execl(dawn_host, dawn_host, "-o", "stdio", (char *)NULL);
        _exit(127);
    }

    int status;
    waitpid(pid, &status, 0);

    printf("dawn_host: %s %d\n", WIFEXITED(status) ? "exit status" : "signal",
           WIFEXITED(status) ? WEXITSTATUS(status) : WTERMSIG(status));
    return result(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_FAILURE,
                  "daemon-noconfig: exits with an error without a config");
}

static const struct {
    const char *name;
    int (*fn)(const char *);
} tests[] = {
    { "reset-missing", reset_missing },
    { "daemon-noconfig", daemon_noconfig },
};

int main(int argc, char **argv)
{
    dawnlog_dest(DAWNLOG_DEST_STDIO);

    for (size_t i = 0; argc > 1 && i < sizeof(tests) / sizeof(tests[0]); i++)
        if (!strcmp(argv[1], tests[i].name))
            return tests[i].fn(argc > 2 ? argv[2] : NULL);

    fprintf(stderr, "usage: %s <test> [path to dawn_host], tests:", argv[0]);
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++)
        fprintf(stderr, " %s", tests[i].name);
    fprintf(stderr, "\n");
    return 2;
}

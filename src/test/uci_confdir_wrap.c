// Linked with -Wl,--wrap=uci_alloc_context: every uci context of the code
// under test reads and writes the config directory given in
// DAWN_TEST_CONFDIR instead of /etc/config.

#include <stdlib.h>
#include <uci.h>

struct uci_context *__real_uci_alloc_context(void);
struct uci_context *__wrap_uci_alloc_context(void);

struct uci_context *__wrap_uci_alloc_context(void)
{
    struct uci_context *ctx = __real_uci_alloc_context();
    const char *dir = getenv("DAWN_TEST_CONFDIR");

    if (ctx && dir) {
        uci_set_confdir(ctx, dir);
        uci_set_savedir(ctx, dir);
    }

    return ctx;
}

// Small unit tests that do not fit the message or transport harnesses.
//
// Usage: test_unit <test>   (see the table at the end)
// Prints PASS or FAIL and exits 0 on PASS.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <gcrypt.h>

#include "crypto.h"
#include "datastorage.h"
#include "memory_utils.h"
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

static const struct {
    const char *name;
    int (*fn)(void);
} tests[] = {
    { "crypto-pad", crypto_pad },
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

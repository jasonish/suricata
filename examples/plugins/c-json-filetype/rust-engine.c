#include "suricata-rust.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef EXAMPLE_NAME
#define EXAMPLE_NAME "example"
#endif

struct Destination {
    uint64_t count;
};

void *sc_eve_open_v1(const uint8_t *name, size_t length)
{
    if (length != sizeof(EXAMPLE_NAME) - 1 || memcmp(name, EXAMPLE_NAME, length) != 0)
        return NULL;
    return calloc(1, sizeof(struct Destination));
}

int sc_eve_write_v1(void *state, const uint8_t *json, size_t length)
{
    struct Destination *dest = state;
    if (fwrite(json, 1, length, stdout) != length || putchar('\n') == EOF)
        return -1;
    dest->count++;
    return 0;
}

int sc_eve_close_v1(void *state)
{
    struct Destination *dest = state;
    fprintf(stderr, "EVE records: %" PRIu64 "\n", dest->count);
    free(dest);
    return fflush(stdout);
}

/* Example packet keyword module. GPL-2.0-only. */
#include "suricata-rust.h"
#include <string.h>

/* Worker state is local to the calling thread, even if multiple
 * library clients use the same module concurrently. */
static _Thread_local size_t active[2];

int sc_keyword_worker_open_v1(size_t index)
{
    if (index >= 2)
        return -1;
    active[index]++;
    return 0;
}

void sc_keyword_worker_close_v1(size_t index)
{
    active[index]--;
}

int sc_keyword_register_v1(size_t index, ScKeywordV1 *info)
{
    if (index == 0) {
        *info = (ScKeywordV1){ "example.ttl", "compare the IP TTL or hop limit" };
    } else if (index == 1) {
        *info = (ScKeywordV1){ "example.dport", "compare the destination port" };
    } else {
        return 0;
    }
    return 1;
}

ptrdiff_t sc_keyword_compile_v1(size_t index, const uint8_t *argument, size_t length,
        uint8_t negated, const ScKeywordPreviousV1 *previous, size_t count, uint8_t *out,
        size_t capacity)
{
    (void)negated;
    if (length == 0 || capacity < 2)
        return -1;
    if (length == 8 && memcmp(argument, "previous", length) == 0) {
        if (count == 0 || previous[count - 1].length != 2)
            return -1;
        memcpy(out, previous[count - 1].data, 2);
        return 2;
    }
    unsigned value = 0;
    for (size_t i = 0; i < length; i++) {
        if (argument[i] < '0' || argument[i] > '9')
            return -1;
        value = value * 10 + (argument[i] - '0');
        if (value > (index == 0 ? 255U : 65535U))
            return -1;
    }
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
    return 2;
}

int sc_keyword_match_v1(size_t index, const uint8_t *compiled, size_t length,
        const ScKeywordPacketV1 *packet)
{
    if (length != 2 || index >= 2 || !active[index])
        return -1;
    unsigned value = ((unsigned)compiled[0] << 8) | compiled[1];
    if (index == 0)
        return packet->ttl == value;
    return (packet->protocol == 6 || packet->protocol == 17) && packet->ports[1] == value;
}

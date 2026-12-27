/* Run the actual RX path with memory-backed indices and descriptors. */
#include <errno.h>
#include <string.h>
#include "xdp.h"

#define CHECK(test) do { if (!(test)) return __LINE__; } while (0)

int SCAfxdpTestRings(void)
{
    uint8_t area[STRIDE * 2] = { 0 }, result[4] = { 0 };
    struct xdp_desc rx[2] = { 0 };
    __u64 fill[2] = { 0 };
    __u32 rp = 0, rc = 0, fp = 0, fc = 0;
    struct SCAfxdp queue = {
        .area = area,
        .rx = { .size = 2, .mask = 1, .producer = &rp, .consumer = &rc, .ring = rx },
        .fill = { .size = 2, .mask = 1, .producer = &fp, .consumer = &fc, .ring = fill },
    };
    CHECK(SCAfxdpRecv(&queue, result, sizeof(result)) == 0);
    memcpy(area + STRIDE + 128, "data", 4);
    rx[0] = (struct xdp_desc){ .addr = STRIDE + 128, .len = 4 };
    rp++;
    CHECK(SCAfxdpRecv(&queue, result, sizeof(result)) == 4);
    CHECK(!memcmp(result, "data", 4));
    CHECK(rc == 1 && fp == 1 && fill[0] == STRIDE);

    queue.unaligned = 1;
    rx[1] = (struct xdp_desc){ .addr = 64 | (128ULL << XSK_UNALIGNED_BUF_OFFSET_SHIFT), .len = 3 };
    memcpy(area + 64 + 128, "abc", 3);
    rp++;
    CHECK(SCAfxdpRecv(&queue, result, sizeof(result)) == 3);
    CHECK(!memcmp(result, "abc", 3));
    CHECK(rc == 2 && fp == 2 && fill[1] == 64);

    /* Wrap both rings and retry when the fill consumer catches up. */
    rx[0] = (struct xdp_desc){ .addr = 192, .len = 3 };
    rp++;
    CHECK(SCAfxdpRecv(&queue, result, sizeof(result)) == 0);
    CHECK(rc == 2 && fp == 2);
    fc++;
    CHECK(SCAfxdpRecv(&queue, result, sizeof(result)) == 3);
    CHECK(rc == 3 && fp == 3 && fill[0] == 192);

    /* Failed copies must leave the descriptor and fill slot available. */
    fc++;
    rp++;
    CHECK(SCAfxdpRecv(&queue, result, 2) == -EMSGSIZE);
    rx[1].addr = AREA_SIZE;
    CHECK(SCAfxdpRecv(&queue, result, sizeof(result)) == -EMSGSIZE);
    rx[1].addr = (uint64_t)(STRIDE - 1) << XSK_UNALIGNED_BUF_OFFSET_SHIFT;
    CHECK(SCAfxdpRecv(&queue, result, sizeof(result)) == -EMSGSIZE);
    CHECK(rc == 3 && fp == 3);
    rx[1].addr = 192;
    CHECK(SCAfxdpRecv(&queue, result, sizeof(result)) == 3);
    CHECK(rc == 4 && fp == 4 && fill[1] == 192);
    return 0;
}

/* Private to the libxdp adapter and its in-memory ring tests. */
#ifndef SURICATA_PACKET_XDP_H
#define SURICATA_PACKET_XDP_H
#include <stddef.h>
#include <stdint.h>
#include <xdp/xsk.h>

#define FRAMES (2 * XSK_RING_PROD__DEFAULT_NUM_DESCS)
#define STRIDE XSK_UMEM__DEFAULT_FRAME_SIZE
#define AREA_SIZE ((size_t)FRAMES * STRIDE)

struct SCAfxdp {
    struct xsk_umem *umem;
    struct xsk_socket *socket;
    struct xsk_ring_prod fill;
    struct xsk_ring_cons rx, completion;
    void *area;
    int membership;
    int unaligned;
};

int SCAfxdpRecv(struct SCAfxdp *queue, uint8_t *dest, size_t capacity);
#endif

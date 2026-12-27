/* Linux AF_XDP RX rings. libxdp defines the ring operations, address
 * translation and corresponding memory barriers as inline C functions.
 * No ring descriptor or reference to kernel-owned data escapes to Rust. */
#include <errno.h>
#include <linux/if_link.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#include "xdp.h"

void SCAfxdpClose(struct SCAfxdp *queue)
{
    if (queue->socket)
        xsk_socket__delete(queue->socket);
    if (queue->umem)
        xsk_umem__delete(queue->umem);
    if (queue->area != MAP_FAILED)
        munmap(queue->area, AREA_SIZE);
    if (queue->membership != -1)
        close(queue->membership);
    free(queue);
}

/* Return a borrowed socket fd on success, or a negative errno. */
int SCAfxdpOpen(struct SCAfxdp **out, const char *name, uint32_t id,
        int mode, int binding, int unaligned, int promisc)
{
    unsigned int index = if_nametoindex(name);
    if (index == 0)
        return -ENODEV;
    struct SCAfxdp *queue = calloc(1, sizeof(*queue));
    if (!queue)
        return -ENOMEM;
    queue->area = MAP_FAILED;
    queue->membership = -1;
    queue->unaligned = unaligned;
    int error;
    if (promisc) {
        /* Socket membership releases our request on close without
         * changing promiscuous mode for other capture clients. */
        struct packet_mreq req = { .mr_ifindex = (int)index, .mr_type = PACKET_MR_PROMISC };
        queue->membership = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
        if (queue->membership < 0 || setsockopt(queue->membership, SOL_PACKET,
                PACKET_ADD_MEMBERSHIP, &req, sizeof(req)) < 0) {
            error = -errno;
            goto fail;
        }
    }
    queue->area = mmap(NULL, AREA_SIZE, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | (unaligned ? MAP_HUGETLB : 0), -1, 0);
    if (queue->area == MAP_FAILED) {
        error = -errno;
        goto fail;
    }
    struct xsk_umem_config mem = {
        .fill_size = FRAMES, .comp_size = XSK_RING_CONS__DEFAULT_NUM_DESCS,
        .frame_size = STRIDE, .flags = unaligned ? XDP_UMEM_UNALIGNED_CHUNK_FLAG : 0,
    };
    error = xsk_umem__create(&queue->umem, queue->area, AREA_SIZE, &queue->fill,
            &queue->completion, &mem);
    if (error)
        goto fail;
    uint32_t pos;
    if (xsk_ring_prod__reserve(&queue->fill, FRAMES, &pos) != FRAMES) {
        error = -ENOSPC;
        goto fail;
    }
    for (uint32_t i = 0; i < FRAMES; i++)
        *xsk_ring_prod__fill_addr(&queue->fill, pos + i) = (uint64_t)i * STRIDE;
    xsk_ring_prod__submit(&queue->fill, FRAMES);
    struct xsk_socket_config cfg = {
        .rx_size = XSK_RING_CONS__DEFAULT_NUM_DESCS,
        .tx_size = XSK_RING_PROD__DEFAULT_NUM_DESCS,
        .xdp_flags = mode == 1 ? XDP_FLAGS_SKB_MODE : mode == 2 ? XDP_FLAGS_DRV_MODE : 0,
        .bind_flags = binding == 1 ? XDP_COPY : binding == 2 ? XDP_ZEROCOPY : 0,
    };
    error = xsk_socket__create(&queue->socket, name, id, queue->umem, &queue->rx, NULL, &cfg);
    if (error)
        goto fail;
    *out = queue;
    return xsk_socket__fd(queue->socket);

fail:
    SCAfxdpClose(queue);
    return error < 0 ? error : -EIO;
}

int SCAfxdpRecv(struct SCAfxdp *queue, uint8_t *dest, size_t capacity)
{
    uint32_t rx, fill;
    if (!xsk_ring_cons__peek(&queue->rx, 1, &rx))
        return 0;
    const struct xdp_desc *desc = xsk_ring_cons__rx_desc(&queue->rx, rx);
    const uint64_t addr = xsk_umem__add_offset_to_addr(desc->addr);
    const uint64_t base = queue->unaligned ? xsk_umem__extract_addr(desc->addr) :
            addr & ~((uint64_t)STRIDE - 1);
    const uint32_t len = desc->len;
    if (base > AREA_SIZE - STRIDE || addr < base || len > STRIDE ||
            addr - base > STRIDE - len || len > capacity || desc->options != 0) {
        xsk_ring_cons__cancel(&queue->rx, 1);
        return -EMSGSIZE;
    }
    if (!xsk_ring_prod__reserve(&queue->fill, 1, &fill)) {
        xsk_ring_cons__cancel(&queue->rx, 1);
        return 0;
    }
    memcpy(dest, xsk_umem__get_data(queue->area, addr), len);
    *xsk_ring_prod__fill_addr(&queue->fill, fill) = base;
    xsk_ring_cons__release(&queue->rx, 1);
    xsk_ring_prod__submit(&queue->fill, 1);
    return (int)len;
}

int SCAfxdpDrops(int fd, uint64_t *drops)
{
    struct xdp_statistics stats = { 0 };
    socklen_t len = sizeof(stats);
    if (getsockopt(fd, SOL_XDP, XDP_STATISTICS, &stats, &len) < 0)
        return -errno;
    *drops = stats.rx_dropped + stats.rx_invalid_descs + stats.rx_ring_full;
    return 0;
}

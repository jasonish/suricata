/* Typed packet, DNS transaction and flow logging. GPL-2.0-only. */
#include "suricata-rust.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    uint64_t packets, flows, dns;
} Counters;

void *sc_logger_open_v1(void)
{
    return calloc(1, sizeof(Counters));
}

int sc_logger_event_v1(void *state, const ScObservationV1 *event,
        const uint8_t *data, size_t length)
{
    Counters *counts = state;
    if (event->kind == SC_LOG_DNS) {
        if (length < 2)
            return -1;
        counts->dns++;
        unsigned id = ((unsigned)data[0] << 8) | data[1];
        fprintf(stderr, "DNS id=%u flow=%" PRIu64 " tx=%" PRIu64 "\n",
                id, event->flow_id, event->tx_id);
        return 0;
    }
    if (event->kind != SC_LOG_FLOW_END && event->kind != SC_LOG_PACKET)
        return 0;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    int family = event->ip_version == 4 ? AF_INET : AF_INET6;
    if (!inet_ntop(family, event->src_ip, src, sizeof(src)) ||
            !inet_ntop(family, event->dest_ip, dst, sizeof(dst)))
        return -1;
    if (event->kind == SC_LOG_PACKET) {
        counts->packets++;
        fprintf(stderr, "Packet %s -> %s (%zu bytes)\n", src, dst, length);
    } else {
        counts->flows++;
        fprintf(stderr, "Flow %s:%u -> %s:%u %s\n", src, event->src_port,
                dst, event->dest_port, (const char *)event->app_proto);
    }
    return 0;
}

int sc_logger_close_v1(void *state)
{
    Counters *counts = state;
    fprintf(stderr, "Logger packets=%" PRIu64 " flows=%" PRIu64 " dns=%" PRIu64 "\n",
            counts->packets, counts->flows, counts->dns);
    free(counts);
    return 0;
}

/* Shared by the custom capture and live examples. GPL-2.0-only. */
#ifndef SC_EXAMPLE_WORKER_H
#define SC_EXAMPLE_WORKER_H

#include "suricata-rust.h"
#include <inttypes.h>
#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *bytes;
    size_t capacity;
    uint64_t frames, alerts, blocked, replaced, marked, rate_changes;
} CaptureStats;

/* Use the action proposed by the threshold configuration. The host can
 * return SC_ACTION_ALERT, SC_ACTION_DROP or SC_ACTION_PASS to override it. */
static uint32_t RateFilter(void *user, const ScRateChangeV1 *change)
{
    CaptureStats *stats = user;
    stats->rate_changes++;
    fprintf(stderr, "Rate filter %" PRIu32 ":%" PRIu32 ":%" PRIu32 " %" PRIu32 " -> %" PRIu32 "\n",
            change->gid, change->sid, change->rev, change->original, change->proposed);
    return change->proposed;
}

static int Inspect(ScWorkerV1 *worker, uint32_t device, CaptureStats *stats,
        const struct pcap_pkthdr *header, const uint8_t *data)
{
    /* libpcap owns its read-only buffer. Reuse a private writable copy. */
    if (!header->caplen || header->caplen > header->len)
        return -1;
    if (stats->capacity < header->caplen) {
        uint8_t *next = realloc(stats->bytes, header->caplen);
        if (!next)
            return -1;
        stats->bytes = next;
        stats->capacity = header->caplen;
    }
    memcpy(stats->bytes, data, header->caplen);
    ScPacketV1 packet = {
        .device = device,
        .timestamp_us = (int64_t)header->ts.tv_sec * 1000000 + header->ts.tv_usec,
        .data = stats->bytes,
        .caplen = header->caplen,
        .wire_len = header->len,
    };
    ScVerdictV1 verdict;
    if (sc_worker_packet_v1(worker, &packet, &verdict, RateFilter, stats))
        return -1;
    /* An inline host would now discard a blocked frame or forward packet.data
     * with a mark of (old & ~verdict.mask) | (verdict.mark & verdict.mask). */
    stats->frames++;
    stats->alerts += verdict.alerts;
    stats->blocked += verdict.blocked;
    stats->replaced += verdict.replaced;
    stats->marked += verdict.mask != 0;
    return 0;
}

static int Finish(ScWorkerV1 *worker, CaptureStats *stats)
{
    int result = sc_worker_close_v1(worker);
    free(stats->bytes);
    fprintf(stderr, "frames=%" PRIu64 " alerts=%" PRIu64 " blocked=%" PRIu64
            " replaced=%" PRIu64 " marked=%" PRIu64 " rate_changes=%" PRIu64 "\n",
            stats->frames, stats->alerts, stats->blocked, stats->replaced,
            stats->marked, stats->rate_changes);
    return result;
}
#endif

/* Host-owned live capture on one or more interfaces. GPL-2.0-only. */
#include "../worker.h"
#include <signal.h>
#include <time.h>

static volatile sig_atomic_t stopping;

static void Stop(int signo)
{
    (void)signo;
    stopping = 1;
}

int main(int argc, char **argv)
{
    ScDeviceV1 *devices = calloc(argc, sizeof(*devices));
    pcap_t **handles = calloc(argc, sizeof(*handles));
    int count = 0, result = 1;
    if (!devices || !handles)
        goto cleanup;
    int engine_argc = 1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0) {
            if (++i >= argc)
                goto usage;
            devices[count++].name = argv[i];
        } else {
            argv[engine_argc++] = argv[i];
        }
    }
    if (!count) {
usage:
        fprintf(stderr, "Usage: %s -i interface [-i interface ...] [Suricata options]\n", argv[0]);
        goto cleanup;
    }

    signal(SIGINT, Stop);
    signal(SIGTERM, Stop);
    for (int i = 0; i < count; i++) {
        char error[PCAP_ERRBUF_SIZE];
        handles[i] = pcap_open_live(devices[i].name, 65535, 0, 50, error);
        if (!handles[i] || pcap_setnonblock(handles[i], 1, error) == PCAP_ERROR) {
            fprintf(stderr, "%s: %s\n", devices[i].name, error);
            goto cleanup;
        }
        devices[i].link = (uint32_t)pcap_datalink(handles[i]);
    }
    ScWorkerV1 *worker = sc_worker_open_v1(engine_argc, (const char *const *)argv, devices, count);
    if (!worker)
        goto cleanup;

    CaptureStats stats = { 0 };
    while (!stopping) {
        int idle = 1;
        for (int i = 0; i < count && !stopping; i++) {
            struct pcap_pkthdr *header;
            const uint8_t *data;
            int status = pcap_next_ex(handles[i], &header, &data);
            if (!status)
                continue;
            if (status < 0) {
                fprintf(stderr, "%s: %s\n", devices[i].name, pcap_geterr(handles[i]));
                goto close_worker;
            }
            idle = 0;
            if (Inspect(worker, i, &stats, header, data))
                goto close_worker;
        }
        if (idle) {
            const struct timespec delay = { .tv_nsec = 5000000 };
            nanosleep(&delay, NULL);
        }
    }
    result = 0;
close_worker:
    if (Finish(worker, &stats))
        result = 1;
cleanup:
    if (handles) {
        for (int i = 0; i < count; i++) {
            if (handles[i])
                pcap_close(handles[i]);
        }
    }
    free(handles);
    free(devices);
    return result;
}

/* Host-owned pcap reader with synchronous verdicts. GPL-2.0-only. */
#include "../worker.h"

int main(int argc, char **argv)
{
    if (argc < 3 || strcmp(argv[argc - 2], "--") != 0) {
        fprintf(stderr, "Usage: %s [Suricata options] -- file.pcap\n", argv[0]);
        return 1;
    }
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[argc - 1], error);
    if (!capture) {
        fprintf(stderr, "%s\n", error);
        return 1;
    }
    ScDeviceV1 device = { "lib0", (uint32_t)pcap_datalink(capture) };
    ScWorkerV1 *worker = sc_worker_open_v1(argc - 2, (const char *const *)argv, &device, 1);
    if (!worker) {
        pcap_close(capture);
        return 1;
    }

    CaptureStats stats = { 0 };
    struct pcap_pkthdr *header;
    const uint8_t *data;
    int status;
    while ((status = pcap_next_ex(capture, &header, &data)) == 1) {
        if (Inspect(worker, 0, &stats, header, data))
            break;
    }
    if (status == PCAP_ERROR)
        fprintf(stderr, "%s\n", pcap_geterr(capture));
    pcap_close(capture);
    return Finish(worker, &stats) || status != PCAP_ERROR_BREAK;
}

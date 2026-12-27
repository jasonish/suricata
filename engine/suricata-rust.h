#ifndef SURICATA_RUST_H
#define SURICATA_RUST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Host calls this with argc NUL-terminated arguments, including argv[0].
 * Returns 0 on success, 1 on failure. No pointers are retained. */
int sc_run_v1(int argc, const char *const *argv);

/* These two helpers keep their original C names. The address is 16 bytes
 * in network order. Compression writes a NUL-terminated string and returns
 * its length without the NUL, or zero on error. Time values are NUL-terminated
 * strings. On failure the output is unchanged and the return value is -1. */
size_t SCIPv6Compress(const uint8_t *address, char *output, size_t capacity);
int SCParseTimeDuration(const char *text, uint64_t *seconds);

/* Incremental file identifiers. One owner per handle. Opening an unknown
 * algorithm returns NULL. Update borrows length bytes until it returns.
 * Close always consumes the handle. For a digest, provide space for the
 * lowercase hex string including NUL (33, 41 or 65 bytes respectively).
 * Pass NULL and zero to discard it. Update and close return 0 or -1. */
typedef struct ScFileHashV1 ScFileHashV1;
enum { SC_FILE_MD5 = 1, SC_FILE_SHA1 = 2, SC_FILE_SHA256 = 3 };
ScFileHashV1 *sc_file_hash_open_v1(uint32_t algorithm);
int sc_file_hash_update_v1(ScFileHashV1 *hash, const uint8_t *bytes, size_t length);
int sc_file_hash_close_v1(ScFileHashV1 *hash, char *output, size_t capacity);

/* Register one or more named devices before submitting packets. The
 * datalink may be a pcap_datalink value or its savefile LINKTYPE value.
 * All strings, including the UTF-8 device names, are copied on open. */
typedef struct ScWorkerV1 ScWorkerV1;
typedef struct {
    const char *name;
    uint32_t link;
} ScDeviceV1;

typedef struct {
    uint32_t device; /* zero-based registration index */
    int64_t timestamp_us; /* Unix microseconds */
    uint8_t *data;
    uint32_t caplen;
    uint32_t wire_len;
} ScPacketV1;

typedef struct {
    uint64_t alerts;
    uint32_t mark;
    uint32_t mask;
    uint8_t blocked;
    uint8_t replaced;
} ScVerdictV1;

enum { SC_ACTION_KEEP = 0, SC_ACTION_ALERT = 1, SC_ACTION_DROP = 2, SC_ACTION_PASS = 3 };
typedef struct {
    uint32_t gid, sid, rev;
    uint32_t original, proposed;
} ScRateChangeV1;

/* Called synchronously on the submitting thread. Borrow the change only
 * during the call. Return an SC_ACTION_* value. KEEP and unknown values
 * retain the proposed action. Do not reenter the worker or touch the frame. */
typedef uint32_t (*ScRateFilterV1)(void *user, const ScRateChangeV1 *change);

/* Pass ordinary engine arguments without a capture source. Use --simulate-ips
 * for inline verdicts. Returns NULL on error. Serialize access to each worker. */
ScWorkerV1 *sc_worker_open_v1(int argc, const char *const *argv,
        const ScDeviceV1 *devices, size_t count);
/* The frame and verdict are separate writable buffers borrowed until return.
 * The caller owns both. An accepted replacement updates data in place.
 * Returns zero on success. On failure discard the verdict and close the
 * worker. A NULL callback keeps the engine's rate-filter decisions. */
int sc_worker_packet_v1(ScWorkerV1 *worker, const ScPacketV1 *packet,
        ScVerdictV1 *verdict, ScRateFilterV1 rate, void *user);
/* Finish outstanding flows and flush output. Consumes the handle even
 * when the return value indicates an error (nonzero). */
int sc_worker_close_v1(ScWorkerV1 *worker);

/* Stateless TCP request/reply parsers. These functions may be called
 * concurrently. All pointers are borrowed until return. Registration
 * returns zero on success and copies a NUL-terminated lowercase name
 * (letters, digits, '-' or '_', starting with a letter) and default TCP
 * destination port in host order. */
typedef struct {
    uint8_t name[32];
    uint16_t port;
} ScProtocolV1;
typedef struct {
    size_t consumed, offset, length, needed;
} ScMessageV1;
int sc_protocol_register_v1(ScProtocolV1 *info);
/* Return 1 to claim the flow, otherwise leave detection to the engine. */
int sc_protocol_probe_v1(const uint8_t *data, size_t length);
/* reverse is 0 for requests, 1 for responses. Return 1 for a complete
 * record with consumed > 0. offset and length select a UTF-8 body within
 * those bytes. Return 0 to request a larger total size in needed, or -1
 * for malformed input. The host buffers partial records and pairs replies
 * with requests in order. */
int sc_protocol_parse_v1(uint8_t reverse, const uint8_t *data, size_t length,
        ScMessageV1 *result);

/* Optional observers. Export open, close and at least one of event and
 * enrich. Each opening thread owns its context. A NULL context reports
 * startup failure. A nonzero event or close result stops processing. */
enum { SC_LOG_PACKET = 1, SC_LOG_FLOW_START = 2, SC_LOG_FLOW_UPDATE = 3,
       SC_LOG_FLOW_END = 4, SC_LOG_DNS = 5 };
typedef struct {
    uint32_t kind;
    uint8_t ip_version, ip_proto, direction, reserved;
    int64_t timestamp_us;
    uint64_t flow_id, tx_id, packet_number;
    uint64_t packets[2], bytes[2]; /* to server, to client */
    uint8_t src_ip[16], dest_ip[16]; /* network bytes, IPv4 in first four */
    uint16_t src_port, dest_port; /* host byte order */
    uint8_t app_proto[32]; /* NUL-terminated */
} ScObservationV1;

void *sc_logger_open_v1(void);
/* Packet addresses follow wire direction. Flow and DNS addresses follow
 * flow orientation. Direction is 1 to server, 2 to client or 0 if unknown.
 * data borrows the frame for packet/update, the message for DNS and is
 * empty for start/end. All inputs expire on return. */
int sc_logger_event_v1(void *state, const ScObservationV1 *event,
        const uint8_t *data, size_t length);
/* Write one JSON object of additional fields into output, without a NUL.
 * Return its length, zero for no fields or -1 on error. The host rejects
 * overwriting fields. flow_id is zero for an event without a flow. */
ptrdiff_t sc_logger_enrich_v1(void *state, uint64_t flow_id, const uint8_t *json,
        size_t length, uint8_t *output, size_t capacity);
int sc_logger_close_v1(void *state);

/* A trusted capture module borrows name and args, returns its owned context
 * and sets a LINKTYPE value. NULL declines the request. The next operation
 * borrows buffer and time_us only until return. Return a positive byte count
 * up to capacity, 0 for EOF, -2 for idle, or -1 for error. Time is Unix us.
 * Close consumes the context and returns zero on success. */
void *sc_capture_open_v1(const uint8_t *name, size_t name_len,
        const uint8_t *args, size_t args_len, uint32_t *link);
int sc_capture_next_v1(void *state, uint8_t *buffer, size_t capacity, int64_t *time_us);
int sc_capture_close_v1(void *state);

/* Packet keywords. A module may register 1 to 256 names. All callbacks
 * are thread-safe. Input and output pointers are borrowed only for this
 * call. Bytes in the IP and transport header spans are in network order.
 * The scalar ports are in host order. Empty spans must not be dereferenced. */
typedef struct {
    char name[64];
    char description[256];
} ScKeywordV1;

typedef struct {
    const uint8_t *data;
    size_t length;
    uint8_t negated;
} ScKeywordPreviousV1;

typedef struct {
    uint8_t version;
    uint8_t protocol;
    uint8_t ttl;
    uint16_t ports[2];
    const uint8_t *ip;
    size_t ip_len;
    const uint8_t *transport;
    size_t transport_len;
    const uint8_t *payload;
    size_t payload_len;
} ScKeywordPacketV1;

/* Start at index 0. Write NUL-terminated UTF-8 fields and return 1 for
 * each keyword, 0 after the last, or -1 to fail registration. */
int sc_keyword_register_v1(size_t index, ScKeywordV1 *info);
/* Compile one argument, with the leading ! removed. The earlier instances
 * of this keyword are in rule order. Write at most capacity (4096) bytes.
 * Return the length or -1 to reject the signature. Do not store pointers. */
ptrdiff_t sc_keyword_compile_v1(size_t index, const uint8_t *argument, size_t length,
        uint8_t negated, const ScKeywordPreviousV1 *previous, size_t count, uint8_t *out,
        size_t capacity);
/* Return 1 for a match or 0 for a miss. The engine handles negation.
 * Any other result fails the condition, including negated tests. */
int sc_keyword_match_v1(size_t index, const uint8_t *compiled, size_t length,
        const ScKeywordPacketV1 *packet);

/* Optional pair. Before inspecting any packets, the engine opens each
 * registered keyword on each detection worker. Store worker state in
 * thread-local storage. On failure clean up the failed open and return
 * nonzero. The engine closes previous successful opens in reverse order,
 * on their original thread. Reload does not repeat initialization. */
int sc_keyword_worker_open_v1(size_t index);
void sc_keyword_worker_close_v1(size_t index);

/* A trusted EVE module exports all three functions. All byte spans are
 * borrowed for the duration of the call and exclude any terminator. */
void *sc_eve_open_v1(const uint8_t *name, size_t length);
int sc_eve_write_v1(void *state, const uint8_t *json, size_t length);
int sc_eve_close_v1(void *state);

#ifdef __cplusplus
}
#endif
#endif

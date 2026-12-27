/* Exercise the same helpers against the staged shared and static library. */
#include "suricata-rust.h"
#include <string.h>

int main(void)
{
    const uint8_t address[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 };
    char output[65];
    if (SCIPv6Compress(address, output, sizeof(output)) != 11 ||
            strcmp(output, "2001:db8::1") != 0)
        return 1;
    if (SCIPv6Compress(address, output, 11) != 0)
        return 2;

    uint64_t seconds;
    if (SCParseTimeDuration("2H", &seconds) != 0 || seconds != 7200 ||
            SCParseTimeDuration("-10", &seconds) != -1 || seconds != 7200)
        return 3;

    const char *expected[] = { "900150983cd24fb0d6963f7d28e17f72",
        "a9993e364706816aba3e25717850c26c9cd0d89d",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" };
    const uint32_t algorithms[] = { SC_FILE_MD5, SC_FILE_SHA1, SC_FILE_SHA256 };
    for (size_t i = 0; i < 3; i++) {
        ScFileHashV1 *hash = sc_file_hash_open_v1(algorithms[i]);
        if (!hash)
            return 4;
        if (sc_file_hash_update_v1(hash, (const uint8_t *)"a", 1) != 0 ||
                sc_file_hash_update_v1(hash, (const uint8_t *)"bc", 2) != 0) {
            sc_file_hash_close_v1(hash, NULL, 0);
            return 5;
        }
        if (sc_file_hash_close_v1(hash, output, strlen(expected[i]) + 1) != 0 ||
                strcmp(output, expected[i]) != 0)
            return 6;
    }
    return 0;
}

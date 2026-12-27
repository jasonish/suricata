/* Copyright (C) 2024 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

#include "suricata-rust.h"
#include "dns-request.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct Source {
    int sent;
    int fail;
};

void *sc_capture_open_v1(const uint8_t *name, size_t name_len,
        const uint8_t *args, size_t args_len, uint32_t *link)
{
    if (name_len != 10 || memcmp(name, "ci-capture", name_len) != 0)
        return NULL;
    if (args_len && (args_len != 4 || memcmp(args, "fail", 4) != 0))
        return NULL;
    struct Source *source = calloc(1, sizeof(*source));
    if (source != NULL) {
        *link = 1;
        source->fail = args_len != 0;
    }
    return source;
}

int sc_capture_next_v1(void *state, uint8_t *buffer, size_t capacity, int64_t *time_us)
{
    struct Source *source = state;
    if (source->fail || capacity < sizeof(DNS_REQUEST))
        return -1;
    if (source->sent)
        return 0;
    struct timespec now;
    if (timespec_get(&now, TIME_UTC) != TIME_UTC)
        return -1;
    *time_us = (int64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000;
    memcpy(buffer, DNS_REQUEST, sizeof(DNS_REQUEST));
    source->sent = 1;
    return sizeof(DNS_REQUEST);
}

int sc_capture_close_v1(void *state)
{
    struct Source *source = state;
    fprintf(stderr, "Captured frames: %d\n", source->sent);
    free(source);
    return 0;
}

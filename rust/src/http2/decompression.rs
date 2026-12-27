/* Copyright (C) 2021 Open Information Security Foundation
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

use super::http2::HTTP2_COMPRESSION_BOMB_LIMIT;
use crate::direction::Direction;
include!("decoder.rs");

pub(super) static HTTP2_BROTLI_MEMCAP: AtomicUsize = AtomicUsize::new(HTTP2_BROTLI_DEFAULT_MEMCAP);

#[derive(Debug)]
pub(super) struct HTTP2Decoder {
    pub decoder_tc: HTTP2DecoderHalf,
    pub decoder_ts: HTTP2DecoderHalf,
}

impl HTTP2Decoder {
    pub fn new() -> HTTP2Decoder {
        HTTP2Decoder {
            decoder_tc: HTTP2DecoderHalf::new(),
            decoder_ts: HTTP2DecoderHalf::new(),
        }
    }

    pub fn http2_encoding_fromvec(&mut self, input: &[u8], dir: Direction) {
        if dir == Direction::ToClient {
            self.decoder_tc.http2_encoding_fromvec(input, HTTP2_BROTLI_MEMCAP.load(Ordering::Relaxed));
        } else {
            self.decoder_ts.http2_encoding_fromvec(input, HTTP2_BROTLI_MEMCAP.load(Ordering::Relaxed));
        }
    }

    pub fn decompress<'a>(
        &mut self, input: &'a [u8], output: &'a mut Vec<u8>, dir: Direction,
    ) -> io::Result<&'a [u8]> {
        if dir == Direction::ToClient {
            return self.decoder_tc.decompress(input, output, unsafe { HTTP2_COMPRESSION_BOMB_LIMIT });
        } else {
            return self.decoder_ts.decompress(input, output, unsafe { HTTP2_COMPRESSION_BOMB_LIMIT });
        }
    }
}

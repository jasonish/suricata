/* Copyright (C) 2020 Open Information Security Foundation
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

//! HTTP/2 parser, detection, logger and application layer module.

#![allow(clippy::result_unit_err)]

mod decompression;
pub mod detect;
pub mod http2;
mod huffman;
pub mod logger;
#[path = "signature.rs"]
mod parser;
#[path = "parser.rs"]
mod wire;
#[cfg(test)]
use parser::HTTP2FrameType;

fn table_limit() -> u32 {
    // Legacy configuration is initialized before parsing starts.
    unsafe { http2::HTTP2_MAX_TABLESIZE }
}
mod range;

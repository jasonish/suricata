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

use super::detect;
use crate::core::SuricataFileContext;
use crate::direction::Direction;
use crate::flow::Flow;
use crate::http2::http2::HTTP2Transaction;
use crate::http2::http2::SURICATA_HTTP2_FILE_CONFIG;

use suricata_sys::sys::{
    HttpRangeContainerBlock, SCHttpRangeAppendData, SCHttpRangeContainerOpenFile,
};

#[cfg(test)]
#[allow(non_snake_case)]
pub(super) unsafe fn SCHttpRangeFreeBlock(_range: *mut HttpRangeContainerBlock) {}
#[cfg(not(test))]
pub(super) use suricata_sys::sys::SCHttpRangeFreeBlock;

#[cfg(test)]
use crate::core::StreamingBufferConfig;
#[cfg(test)]
use crate::filecontainer::FileContainer;
#[cfg(not(test))]
pub(super) use suricata_sys::sys::SCHTPFileCloseHandleRange;
#[cfg(test)]
#[allow(non_snake_case)]
pub(super) unsafe fn SCHTPFileCloseHandleRange(
    _sbcfg: &StreamingBufferConfig, _fc: *mut FileContainer, _flags: u16,
    _c: *mut HttpRangeContainerBlock, _data: *const u8, _data_len: u32,
) -> bool {
    true
}

include!("range_parse.rs");

#[no_mangle]
pub unsafe extern "C" fn SCHttpParseContentRange(
    cr: &mut HTTPContentRange, buffer: *const u8, buffer_len: u32,
) -> std::os::raw::c_int {
    let slice = build_slice!(buffer, buffer_len as usize);
    match http2_parse_content_range(slice) {
        Ok((_, c)) => {
            *cr = c;
            return 0;
        }
        _ => {
            return -1;
        }
    }
}

fn http2_range_key_get(tx: &mut HTTP2Transaction) -> Result<(Vec<u8>, usize), ()> {
    let hostv = detect::http2_frames_get_header_first_value(tx, Direction::ToServer, ":authority")?;
    let mut hostv = &hostv[..];
    if let Some(p) = hostv.iter().position(|&x| x == b':') {
        hostv = &hostv[..p];
    }
    let uriv = detect::http2_frames_get_header_first_value(tx, Direction::ToServer, ":path")?;
    let mut uriv = &uriv[..];
    if let Some(p) = uriv.iter().position(|&x| x == b'?') {
        uriv = &uriv[..p];
    }
    if let Some(p) = uriv.iter().rposition(|&x| x == b'/') {
        uriv = &uriv[p..];
    }
    let mut r = Vec::with_capacity(hostv.len() + uriv.len());
    r.extend_from_slice(hostv);
    r.extend_from_slice(uriv);
    return Ok((r, hostv.len()));
}

pub fn http2_range_open(
    tx: &mut HTTP2Transaction, v: &HTTPContentRange, flow: *const Flow,
    cfg: &'static SuricataFileContext, dir: Direction, data: &[u8],
) {
    if v.end <= 0 || v.size <= 0 {
        // skipped for incomplete range information
        return;
    }
    if v.end == v.size - 1 && v.start == 0 {
        // whole file in one range
        return;
    }
    let flags = if dir == Direction::ToServer {
        tx.ft_ts.file_flags
    } else {
        tx.ft_tc.file_flags
    };
    if let Ok((key, index)) = http2_range_key_get(tx) {
        let name = &key[index..];
        tx.file_range = unsafe {
            SCHttpRangeContainerOpenFile(
                key.as_ptr(),
                key.len() as u32,
                flow,
                v as *const _ as *const suricata_sys::sys::HTTPContentRange,
                cfg.files_sbcfg,
                name.as_ptr(),
                name.len() as u16,
                flags,
                data.as_ptr(),
                data.len() as u32,
            )
        };
    }
}

pub fn http2_range_append(
    cfg: &'static SuricataFileContext, fr: *mut HttpRangeContainerBlock, data: &[u8],
) {
    unsafe {
        SCHttpRangeAppendData(cfg.files_sbcfg, fr, data.as_ptr(), data.len() as u32);
    }
}

pub fn http2_range_close(tx: &mut HTTP2Transaction, dir: Direction, data: &[u8]) {
    let added = if let Some(sfcm) = unsafe { SURICATA_HTTP2_FILE_CONFIG } {
        let (files, flags) = if dir == Direction::ToServer {
            (&mut tx.ft_ts.file, tx.ft_ts.file_flags)
        } else {
            (&mut tx.ft_tc.file, tx.ft_tc.file_flags)
        };
        unsafe {
            let added = SCHTPFileCloseHandleRange(
                sfcm.files_sbcfg,
                files,
                flags,
                tx.file_range,
                data.as_ptr(),
                data.len() as u32,
            );
            SCHttpRangeFreeBlock(tx.file_range);
            added
        }
    } else {
        false
    };
    tx.file_range = std::ptr::null_mut();
    if added {
        tx.tx_data.incr_files_opened();
    }
}

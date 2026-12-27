/* Copyright (C) 2023 Open Information Security Foundation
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

use std::os::raw::c_char;
include!("timestamp.rs");

/// Format a x509 ISO timestamp into the provided C buffer.
///
/// Returns false if an error occurs, otherwise true is returned if
/// the timestamp is properly formatted into the provided buffer.
///
/// # Safety
///
/// Access buffers from C that are expected to be valid.
#[no_mangle]
pub unsafe extern "C" fn sc_x509_format_timestamp(
    timestamp: i64, buf: *mut c_char, size: usize,
) -> bool {
    let timestamp = match format_timestamp(timestamp) {
        Ok(ts) => ts,
        Err(_) => return false,
    };
    crate::ffi::strings::copy_to_c_char(timestamp, buf, size)
}

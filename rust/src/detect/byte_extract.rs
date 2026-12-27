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

// Author: Jeff Lucovsky <jlucovsky@oisf.net>

pub use crate::detect::byte_extract_native::*;
use crate::detect::{ByteBase, ByteEndian};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

#[repr(C)]
#[derive(Debug)]
pub struct SCDetectByteExtractData {
    local_id: u8,
    nbytes: u8,
    offset: i16,
    name: *const c_char,
    flags: u16,
    endian: ByteEndian, // big, little, dce
    base: ByteBase,     // From string or dce
    align_value: u8,
    multiplier_value: u16,
    id: u16,
}

impl Drop for SCDetectByteExtractData {
    fn drop(&mut self) {
        unsafe {
            if !self.name.is_null() {
                let _ = CString::from_raw(self.name as *mut c_char);
            }
        }
    }
}

/// Intermediary function between the C code and the parsing functions.
#[no_mangle]
pub unsafe extern "C" fn SCByteExtractParse(c_arg: *const c_char) -> *mut SCDetectByteExtractData {
    if c_arg.is_null() {
        return std::ptr::null_mut();
    }

    if let Ok(arg) = CStr::from_ptr(c_arg).to_str() {
        match parse_byteextract(arg) {
            Ok((_, detect)) => {
                let Ok(name) = CString::new(detect.name) else { return std::ptr::null_mut() };
                return Box::into_raw(Box::new(SCDetectByteExtractData {
                    local_id: 0,
                    nbytes: detect.nbytes,
                    offset: detect.offset,
                    name: name.into_raw(),
                    flags: detect.flags,
                    endian: detect.endian,
                    base: detect.base,
                    align_value: detect.align_value,
                    multiplier_value: detect.multiplier_value,
                    id: 0,
                }));
            }
            Err(_) => return std::ptr::null_mut(),
        };
    };

    return std::ptr::null_mut();
}

#[no_mangle]
pub unsafe extern "C" fn SCByteExtractFree(ptr: *mut SCDetectByteExtractData) {
    if !ptr.is_null() {
        let _ = Box::from_raw(ptr);
    }
}

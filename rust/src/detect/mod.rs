/* Copyright (C) 2022 Open Information Security Foundation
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

//! Module for rule parsing.

pub mod byte_extract;
pub mod byte_math;
pub mod datasets;
pub mod entropy;
pub mod error;
pub mod float;
pub mod flow;
pub mod fragbits;
pub mod iprep;
pub mod parser;
pub mod requires;
pub mod stream_size;
pub mod tcp;
pub mod tojson;
pub mod transforms;
pub mod uint;
pub mod uri;
pub mod vlan;

use std::ffi::{c_void, CString};

include!("enum_string.rs");

pub use suricata_ffi::detect::{
    helper_keyword_register_multi_buffer, helper_keyword_register_sticky_buffer,
    SigTableElmtStickyBuffer,
};

#[repr(C)]
#[allow(non_snake_case)]
/// Names of SigTableElmt for release by rust
pub struct SCSigTableNamesElmt {
    /// keyword name
    pub name: *mut libc::c_char,
    /// keyword description
    pub desc: *mut libc::c_char,
    /// keyword documentation url
    pub url: *mut libc::c_char,
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectSigMatchNamesFree(kw: &mut SCSigTableNamesElmt) {
    let _ = CString::from_raw(kw.name);
    let _ = CString::from_raw(kw.desc);
    if !kw.url.is_null() {
        let _ = CString::from_raw(kw.url);
    }
}

pub use suricata_sys::sys::{
    SIGMATCH_INFO_BITFLAGS_UINT, SIGMATCH_INFO_ENUM_UINT, SIGMATCH_INFO_MULTI_BUFFER,
    SIGMATCH_INFO_MULTI_UINT, SIGMATCH_INFO_STICKY_BUFFER, SIGMATCH_INFO_UINT16,
    SIGMATCH_INFO_UINT32, SIGMATCH_INFO_UINT64, SIGMATCH_INFO_UINT8, SIGMATCH_NOOPT,
    SIGMATCH_OPTIONAL_OPT, SIGMATCH_QUOTES_MANDATORY, SIGMATCH_SUPPORT_FIREWALL,
};

#[derive(Default)]
pub(crate) struct DetectThreadBuf {
    pub data: Vec<u8>,
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectThreadBufDataInit(_cfg: *mut c_void) -> *mut c_void {
    let boxed = Box::new(DetectThreadBuf::default());
    return Box::into_raw(boxed) as *mut c_void;
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectThreadBufDataFree(ctx: *mut c_void) {
    std::mem::drop(Box::from_raw(ctx as *mut DetectThreadBuf));
}

mod byte_format;
pub use byte_format::{ByteBase, ByteEndian};
use byte_format::{get_endian_value, get_string_value};
pub mod byte_math_native;
pub mod byte_extract_native;

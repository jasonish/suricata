/* Copyright (C) 2026 Open Information Security Foundation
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

use crate::detect::SIGMATCH_NOOPT;
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, InspectionBuffer, SCDetectHelperTransformRegister,
    SCDetectSignatureAddTransform, SCInspectionBufferCheckAndExpand, SCInspectionBufferTruncate,
    SCTransformTableElmt, Signature,
};

use std::os::raw::{c_int, c_void};
use std::ptr;

static mut G_TRANSFORM_JSON_NORMALIZE_ID: c_int = 0;

unsafe extern "C" fn json_normalize_setup(
    _de: *mut DetectEngineCtx, s: *mut Signature, _opt: *const std::os::raw::c_char,
) -> c_int {
    return SCDetectSignatureAddTransform(s, G_TRANSFORM_JSON_NORMALIZE_ID, ptr::null_mut());
}

include!("native/json.rs");

unsafe extern "C" fn json_normalize_transform(
    _det: *mut DetectEngineThreadCtx, buffer: *mut InspectionBuffer, _ctx: *const c_void,
) {
    let input = (*buffer).inspect;
    let input_len = (*buffer).inspect_len;
    if input.is_null() || input_len == 0 {
        return;
    }
    if (*buffer).inspect_offset > 0 {
        // Only apply json_normalize transform if we are at the beginning of the buffer.
        // Otherwise, we do not know in which state to start
        return;
    }
    let input = build_slice!(input, input_len as usize);

    let output = SCInspectionBufferCheckAndExpand(buffer, input_len);
    if output.is_null() {
        // allocation failure
        return;
    }
    let output = std::slice::from_raw_parts_mut(output, input_len as usize);

    let out_len = json_normalize_transform_do(input, output);

    SCInspectionBufferTruncate(buffer, out_len);
}

#[no_mangle]
pub unsafe extern "C" fn DetectTransformJsonDecodeRegister() {
    let kw = SCTransformTableElmt {
        name: b"json_normalize\0".as_ptr() as *const libc::c_char,
        desc: b"modify buffer to normalize and compact json-encoded data\0".as_ptr()
            as *const libc::c_char,
        url: b"/rules/transforms.html#json-normalize\0".as_ptr() as *const libc::c_char,
        Setup: Some(json_normalize_setup),
        flags: SIGMATCH_NOOPT,
        Transform: Some(json_normalize_transform),
        Free: None,
        TransformValidate: None,
        TransformId: None,
    };
    G_TRANSFORM_JSON_NORMALIZE_ID = SCDetectHelperTransformRegister(&kw);
    if G_TRANSFORM_JSON_NORMALIZE_ID < 0 {
        SCLogWarning!("Failed registering transform json_normalize");
    }
}

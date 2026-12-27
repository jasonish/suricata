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

use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, InspectionBuffer, SCDetectHelperTransformRegister,
    SCDetectSignatureAddTransform, SCInspectionBufferCheckAndExpand, SCInspectionBufferTruncate,
    SCTransformTableElmt, Signature,
};

use std::os::raw::{c_int, c_void};

use std::ffi::CStr;

static mut G_TRANSFORM_SUBSLICE_ID: c_int = 0;

#[path = "native/subslice.rs"]
mod shared;
use shared::*;

unsafe fn subslice_parse(raw: *const std::os::raw::c_char) -> *mut c_void {
    let raw: &CStr = CStr::from_ptr(raw);
    if let Ok(s) = raw.to_str() {
        let ctx = match parse_subslice(s) {
            Ok(ctx) => ctx,
            Err(error) => {
                SCLogError!("{}", error);
                return std::ptr::null_mut();
            }
        };
        return Box::into_raw(Box::new(ctx)) as *mut _;
    }
    return std::ptr::null_mut();
}

unsafe extern "C" fn subslice_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    std::mem::drop(Box::from_raw(ctx as *mut DetectTransformSubsliceData));
}

unsafe extern "C" fn subslice_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, opt_str: *const std::os::raw::c_char,
) -> c_int {
    if opt_str.is_null() {
        return -1;
    }

    let ctx = subslice_parse(opt_str);
    if ctx.is_null() {
        return -1;
    }

    let r = SCDetectSignatureAddTransform(s, G_TRANSFORM_SUBSLICE_ID, ctx);
    if r != 0 {
        subslice_free(de, ctx);
    }

    return r;
}

fn subslice_transform_do(
    input: &[u8], output: &mut [u8], ctx: &DetectTransformSubsliceData,
) -> u32 {
    let Some(slice) = subslice_apply(input, ctx) else {
        return 0;
    };

    let len = slice.len();

    // Use ptr::copy which handles both overlapping and non-overlapping memory correctly.
    unsafe {
        std::ptr::copy(slice.as_ptr(), output.as_mut_ptr(), len);
    }

    len as u32
}

unsafe extern "C" fn subslice_transform(
    _det: *mut DetectEngineThreadCtx, buffer: *mut InspectionBuffer, ctx: *const c_void,
) {
    let input = (*buffer).inspect;
    let input_len = (*buffer).inspect_len;
    if input.is_null() || input_len == 0 {
        return;
    }

    let output = SCInspectionBufferCheckAndExpand(buffer, input_len);
    if output.is_null() {
        return;
    }
    let output = std::slice::from_raw_parts_mut(output, input_len as usize);
    let ctx = cast_pointer!(ctx, DetectTransformSubsliceData);
    let input = build_slice!(input, input_len as usize);
    let out_length = subslice_transform_do(input, output, ctx);
    SCInspectionBufferTruncate(buffer, out_length);
}

unsafe extern "C" fn subslice_id(data: *mut *const u8, length: *mut u32, ctx: *const c_void) {
    if data.is_null() || length.is_null() || ctx.is_null() {
        return;
    }

    // This works because the structure is flat
    // Once variables are really implemented, we should investigate if the structure should own
    // its serialization or just borrow it to a caller
    *data = ctx as *const u8;
    *length = std::mem::size_of::<DetectTransformSubsliceData>() as u32;
}

#[no_mangle]
pub unsafe extern "C" fn DetectTransformSubsliceRegister() {
    let kw = SCTransformTableElmt {
        name: b"subslice\0".as_ptr() as *const libc::c_char,
        desc: b"create a subslice from the current buffer\0".as_ptr() as *const libc::c_char,
        url: b"/rules/transforms.html#subslice\0".as_ptr() as *const libc::c_char,
        Setup: Some(subslice_setup),
        flags: 0,
        Transform: Some(subslice_transform),
        Free: Some(subslice_free),
        TransformValidate: None,
        TransformId: Some(subslice_id),
    };
    unsafe {
        G_TRANSFORM_SUBSLICE_ID = SCDetectHelperTransformRegister(&kw);
        if G_TRANSFORM_SUBSLICE_ID < 0 {
            SCLogWarning!("Failed registering transform subslice");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_STRING: &[u8] = b"this is suricata";

    // Test that overlapping buffers work correctly (input == output)
    // This simulates the case where C code may pass the same buffer
    #[test]
    fn test_subslice_transform_overlapping_buffer() {
        let expected_output = b"is is suricata";

        let mut buf = Vec::new();
        buf.extend_from_slice(TEST_STRING);

        // Simulate overlapping buffers using unsafe code
        let ctx = parse_subslice("2").unwrap();
        unsafe {
            let ptr = buf.as_mut_ptr();
            let len = buf.len();
            let input_slice = std::slice::from_raw_parts(ptr, len);
            let output_slice = std::slice::from_raw_parts_mut(ptr, len);
            let cnt = subslice_transform_do(input_slice, output_slice, &ctx);
            assert_eq!(cnt, expected_output.len() as u32);
            assert_eq!(&buf[..cnt as usize], expected_output);
        }
    }

    // Test overlapping buffer with negative offset
    #[test]
    fn test_subslice_transform_overlapping_buffer_negative_offset() {
        let expected_output = b"ata";

        let mut buf = Vec::new();
        buf.extend_from_slice(TEST_STRING);

        // Simulate overlapping buffers using unsafe code
        let ctx = parse_subslice("-3").unwrap();
        unsafe {
            let ptr = buf.as_mut_ptr();
            let len = buf.len();
            let input_slice = std::slice::from_raw_parts(ptr, len);
            let output_slice = std::slice::from_raw_parts_mut(ptr, len);
            let cnt = subslice_transform_do(input_slice, output_slice, &ctx);
            assert_eq!(cnt, expected_output.len() as u32);
            assert_eq!(&buf[..cnt as usize], expected_output);
        }
    }

    // Test excessive negative nbytes with truncate
}

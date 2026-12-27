/* Copyright (C) 2024-2026 Open Information Security Foundation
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
    SCTransformTableElmt, Signature, SIGMATCH_QUOTES_OPTIONAL,
};

use super::varkey::{
    byte_var_key_bytes, parse_byte_var, parse_key_location, resolve_byte_var, strip_keyword_prefix,
    variable_key_bytes, ByteVarKey, ByteVarSpec, VariableKeyLocation,
};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};

static mut G_TRANSFORM_XOR_ID: c_int = 0;

include!("native/xor.rs");

unsafe extern "C" fn xor_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, opt_str: *const c_char,
) -> c_int {
    let input = match CStr::from_ptr(opt_str).to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };
    let parsed = match xor_parse_options(input) {
        Some(p) => p,
        None => return -1,
    };
    let xor_offset = parsed.xor_offset.unwrap_or(0);
    let key_source = match parsed.key_spec {
        XorKeySpec::Hex(key) => XorKeySource::Static(key),
        XorKeySpec::Var(loc) => XorKeySource::Variable(loc),
        XorKeySpec::ByteVar(spec) => match resolve_byte_var(s, &spec) {
            Some(key) => XorKeySource::ByteVar(key),
            None => return -1,
        },
    };

    let ctx = Box::into_raw(Box::new(build_xor_data(key_source, xor_offset))) as *mut c_void;

    let r = SCDetectSignatureAddTransform(s, G_TRANSFORM_XOR_ID, ctx);
    if r != 0 {
        xor_free(de, ctx);
    }
    r
}

unsafe extern "C" fn xor_transform(
    det: *mut DetectEngineThreadCtx, buffer: *mut InspectionBuffer, ctx: *const c_void,
) {
    let input = (*buffer).inspect;
    let input_len = (*buffer).inspect_len;
    if input.is_null() || input_len == 0 {
        return;
    }
    let input = build_slice!(input, input_len as usize);

    let output = SCInspectionBufferCheckAndExpand(buffer, input_len);
    if output.is_null() {
        // allocation failure
        return;
    }
    let output = std::slice::from_raw_parts_mut(output, input_len as usize);

    let ctx = cast_pointer!(ctx, DetectTransformXorData);
    let xor_offset = ctx.xor_offset as usize;

    if xor_offset > input.len() {
        return;
    }

    // `output` is buffer->buf, which aliases `input` once any prior transform
    // has run (SCInspectionBufferTruncate points `inspect` at `buf`). For a
    // variable key the key bytes live inside `input`, so an in-place XOR would
    // overwrite them mid-pass when the key overlaps the decoded region. Copy
    // the key out first; nbytes is at most u8::MAX, so it stays on the stack.
    let mut var_key = [0u8; u8::MAX as usize];
    let key: &[u8] = match &ctx.key_source {
        XorKeySource::Static(key) => key,
        XorKeySource::Variable(location) => match variable_key_bytes(input, location) {
            Some(k) => {
                var_key[..k.len()].copy_from_slice(k);
                &var_key[..k.len()]
            }
            None => return,
        },
        XorKeySource::ByteVar(key) => match byte_var_key_bytes(det, key, &mut var_key) {
            Some(k) => k,
            None => return,
        },
    };

    xor_transform_do(input, output, key, xor_offset);
    SCInspectionBufferTruncate(buffer, input_len);
}

unsafe extern "C" fn xor_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    drop(Box::from_raw(ctx as *mut DetectTransformXorData));
}

unsafe extern "C" fn xor_id(data: *mut *const u8, length: *mut u32, ctx: *const c_void) {
    if data.is_null() || length.is_null() || ctx.is_null() {
        return;
    }

    let ctx = cast_pointer!(ctx, DetectTransformXorData);
    *data = ctx.id_buf.as_ptr();
    *length = ctx.id_buf.len() as u32;
}

#[no_mangle]
pub unsafe extern "C" fn DetectTransformXorRegister() {
    let kw = SCTransformTableElmt {
        name: b"xor\0".as_ptr() as *const libc::c_char,
        desc: b"modify buffer via XOR decoding before inspection\0".as_ptr() as *const libc::c_char,
        url: b"/rules/transforms.html#xor\0".as_ptr() as *const libc::c_char,
        Setup: Some(xor_setup),
        flags: SIGMATCH_QUOTES_OPTIONAL,
        Transform: Some(xor_transform),
        Free: Some(xor_free),
        TransformValidate: None,
        TransformId: Some(xor_id),
    };
    unsafe {
        G_TRANSFORM_XOR_ID = SCDetectHelperTransformRegister(&kw);
        if G_TRANSFORM_XOR_ID < 0 {
            SCLogWarning!("Failed registering transform xor");
        }
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    // Build an id_buf for a variable (in-buffer) key the same way build_xor_data does.
    fn make_id_buf_var(key_offset: u16, nbytes: u8, xor_offset: u32) -> Vec<u8> {
        let [lo, hi] = key_offset.to_le_bytes();
        let mut buf = vec![0x01, lo, hi, nbytes];
        buf.extend_from_slice(&xor_offset.to_le_bytes());
        buf
    }

    // Build an id_buf for a static key the same way build_xor_data does.
    fn make_id_buf_static(key: &[u8], xor_offset: u32) -> Vec<u8> {
        let mut buf = vec![0x00];
        buf.extend_from_slice(key);
        buf.extend_from_slice(&xor_offset.to_le_bytes());
        buf
    }

    #[test]
    fn ffi_test_xor_id_variable_key() {
        // key_offset=0, nbytes=1, xor_offset=0 → [0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]
        let data = build_xor_data(
            XorKeySource::Variable(VariableKeyLocation {
                offset: 0,
                nbytes: 1,
            }),
            0,
        );
        assert_eq!(data.id_buf, make_id_buf_var(0, 1, 0));
        let ctx_ptr: *const c_void = &data as *const _ as *const c_void;
        let mut data_ptr: *const u8 = std::ptr::null();
        let mut length: u32 = 0;
        unsafe {
            xor_id(&mut data_ptr, &mut length, ctx_ptr as *mut c_void);
            assert!(!data_ptr.is_null());
            assert_eq!(length, 8);
            assert_eq!(
                std::slice::from_raw_parts(data_ptr, 8),
                &[0x01u8, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]
            );
        }
    }

    #[test]
    fn ffi_test_xor_id() {
        // Static key [1,2,3,4,5] with xor_offset=0: id = [0x00, key_bytes..., 0,0,0,0]
        let key = vec![1u8, 2, 3, 4, 5];
        let data = build_xor_data(XorKeySource::Static(key.clone()), 0);
        assert_eq!(data.id_buf, make_id_buf_static(&key, 0));

        let ctx_ptr: *const c_void = &data as *const _ as *const c_void;
        let mut data_ptr: *const u8 = std::ptr::null();
        let mut length: u32 = 0;

        unsafe {
            xor_id(&mut data_ptr, &mut length, ctx_ptr as *mut c_void);
            assert!(!data_ptr.is_null());
            assert_eq!(length, 10);
            let actual = std::slice::from_raw_parts(data_ptr, length as usize);
            assert_eq!(actual, &[0, 1, 2, 3, 4, 5, 0, 0, 0, 0]);
        }
    }
}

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

use nom8::character::complete::{char, digit1, space0};
use nom8::combinator::{map_opt, opt, verify};
use nom8::error::{make_error, ErrorKind};
use nom8::IResult;
use nom8::Parser;

use std::os::raw::{c_int, c_void};

use super::constant::{EnipCommand, EnipStatus};
use super::enip::{EnipTransaction, ALPROTO_ENIP};
use super::parser::{
    CipData, CipDir, EnipCipPathSegment, EnipCipRequestPayload, EnipCipResponsePayload,
    EnipItemPayload, EnipPayload, CIP_MULTIPLE_SERVICE,
};

use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_match_uint, detect_parse_uint_enum, detect_uint_match_at_index, DetectUintArrayData,
    DetectUintData, DetectUintIndex, SCDetectU16Free, SCDetectU16Match, SCDetectU16Parse,
    SCDetectU32ArrayFree, SCDetectU32ArrayParse, SCDetectU32Free, SCDetectU32Match,
    SCDetectU32Parse, SCDetectU8Free, SCDetectU8Match, SCDetectU8Parse,
};
use crate::detect::{
    helper_keyword_register_sticky_buffer, EnumString, SigTableElmtStickyBuffer,
    SIGMATCH_INFO_ENUM_UINT, SIGMATCH_INFO_MULTI_UINT, SIGMATCH_INFO_UINT16, SIGMATCH_INFO_UINT32,
    SIGMATCH_INFO_UINT8,
};
use crate::jsonbuilder::JsonBuilder;
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectBufferSetActiveList,
    SCDetectHelperBufferMpmRegister, SCDetectHelperBufferProgressRegister,
    SCDetectHelperKeywordJsonInfoRegister, SCDetectHelperKeywordRegister,
    SCDetectSignatureSetAppProto, SCJsonBuilder, SCSigMatchAppendSMToList, SCSigTableAppLiteElmt,
    SigMatchCtx, Signature,
};

use crate::direction::Direction;

use std::ffi::CStr;

unsafe fn parse_command(raw: *const std::os::raw::c_char) -> *mut DetectUintData<u16> {
    let raw: &CStr = CStr::from_ptr(raw); //unsafe
    if let Ok(s) = raw.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u16, EnipCommand>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

unsafe fn parse_status(raw: *const std::os::raw::c_char) -> *mut DetectUintData<u32> {
    let raw: &CStr = CStr::from_ptr(raw); //unsafe
    if let Ok(s) = raw.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u32, EnipStatus>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

include!("keywords.rs");

static mut G_ENIP_CIPSERVICE_KW_ID: u16 = 0;
static mut G_ENIP_CIPSERVICE_BUFFER_ID: c_int = 0;
static mut G_ENIP_CAPABILITIES_KW_ID: u16 = 0;
static mut G_ENIP_CAPABILITIES_BUFFER_ID: c_int = 0;
static mut G_ENIP_CIP_ATTRIBUTE_KW_ID: u16 = 0;
static mut G_ENIP_CIP_ATTRIBUTE_BUFFER_ID: c_int = 0;
static mut G_ENIP_CIP_CLASS_KW_ID: u16 = 0;
static mut G_ENIP_CIP_CLASS_BUFFER_ID: c_int = 0;
static mut G_ENIP_VENDOR_ID_KW_ID: u16 = 0;
static mut G_ENIP_VENDOR_ID_BUFFER_ID: c_int = 0;
static mut G_ENIP_STATUS_KW_ID: u16 = 0;
static mut G_ENIP_STATUS_BUFFER_ID: c_int = 0;
static mut G_ENIP_STATE_KW_ID: u16 = 0;
static mut G_ENIP_STATE_BUFFER_ID: c_int = 0;
static mut G_ENIP_SERIAL_KW_ID: u16 = 0;
static mut G_ENIP_SERIAL_BUFFER_ID: c_int = 0;
static mut G_ENIP_REVISION_KW_ID: u16 = 0;
static mut G_ENIP_REVISION_BUFFER_ID: c_int = 0;
static mut G_ENIP_PROTOCOL_VERSION_KW_ID: u16 = 0;
static mut G_ENIP_PROTOCOL_VERSION_BUFFER_ID: c_int = 0;
static mut G_ENIP_PRODUCT_CODE_KW_ID: u16 = 0;
static mut G_ENIP_PRODUCT_CODE_BUFFER_ID: c_int = 0;
static mut G_ENIP_IDENTITY_STATUS_KW_ID: u16 = 0;
static mut G_ENIP_IDENTITY_STATUS_BUFFER_ID: c_int = 0;
static mut G_ENIP_DEVICE_TYPE_KW_ID: u16 = 0;
static mut G_ENIP_DEVICE_TYPE_BUFFER_ID: c_int = 0;
static mut G_ENIP_COMMAND_KW_ID: u16 = 0;
static mut G_ENIP_COMMAND_BUFFER_ID: c_int = 0;
static mut G_ENIP_CIP_STATUS_KW_ID: u16 = 0;
static mut G_ENIP_CIP_STATUS_BUFFER_ID: c_int = 0;
static mut G_ENIP_CIP_INSTANCE_KW_ID: u16 = 0;
static mut G_ENIP_CIP_INSTANCE_BUFFER_ID: c_int = 0;
static mut G_ENIP_CIP_EXTENDEDSTATUS_KW_ID: u16 = 0;
static mut G_ENIP_CIP_EXTENDEDSTATUS_BUFFER_ID: c_int = 0;
static mut G_ENIP_PRODUCT_NAME_BUFFER_ID: c_int = 0;
static mut G_ENIP_SERVICE_NAME_BUFFER_ID: c_int = 0;

unsafe fn parse_cip_service(raw: *const std::os::raw::c_char) -> *mut c_void {
    let raw: &CStr = CStr::from_ptr(raw); //unsafe
    if let Ok(s) = raw.to_str() {
        if let Ok((_, ctx)) = enip_parse_cip_service(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

unsafe extern "C" fn cipservice_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = parse_cip_service(raw);
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_CIPSERVICE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_CIPSERVICE_BUFFER_ID,
    )
    .is_null()
    {
        cipservice_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn cipservice_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    std::mem::drop(Box::from_raw(ctx as *mut DetectCipServiceData));
}

unsafe extern "C" fn cipservice_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectCipServiceData);
    return enip_tx_has_cip_service(tx, flags.into(), ctx);
}

unsafe extern "C" fn capabilities_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_CAPABILITIES_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_CAPABILITIES_BUFFER_ID,
    )
    .is_null()
    {
        capabilities_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn capabilities_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(v) = tx_get_capabilities(tx) {
        return SCDetectU16Match(v, ctx);
    }
    return 0;
}

unsafe extern "C" fn capabilities_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn cip_attribute_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU32ArrayParse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_CIP_ATTRIBUTE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_CIP_ATTRIBUTE_BUFFER_ID,
    )
    .is_null()
    {
        cip_attribute_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn cip_attribute_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    return enip_tx_has_cip_attribute(tx, ctx);
}

unsafe extern "C" fn cip_attribute_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    SCDetectU32ArrayFree(ctx);
}

unsafe extern "C" fn cip_class_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU32ArrayParse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_CIP_CLASS_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_CIP_CLASS_BUFFER_ID,
    )
    .is_null()
    {
        cip_class_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn cip_class_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    return enip_tx_has_cip_segment(tx, ctx, 8);
}

unsafe extern "C" fn cip_class_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    SCDetectU32ArrayFree(ctx);
}

unsafe extern "C" fn vendor_id_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_VENDOR_ID_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_VENDOR_ID_BUFFER_ID,
    )
    .is_null()
    {
        vendor_id_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn vendor_id_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_vendor_id(tx) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn vendor_id_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn status_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = parse_status(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_STATUS_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_STATUS_BUFFER_ID,
    )
    .is_null()
    {
        status_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn status_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    if let Some(x) = enip_get_status(tx, flags.into()) {
        return SCDetectU32Match(x, ctx);
    }
    return 0;
}

unsafe extern "C" fn status_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    SCDetectU32Free(ctx);
}

unsafe extern "C" fn state_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU8Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_STATE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_STATE_BUFFER_ID,
    )
    .is_null()
    {
        state_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn state_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    if let Some(val) = tx_get_state(tx) {
        return SCDetectU8Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn state_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Free(ctx);
}

unsafe extern "C" fn serial_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU32Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_SERIAL_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_SERIAL_BUFFER_ID,
    )
    .is_null()
    {
        serial_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn serial_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    if let Some(val) = tx_get_serial(tx) {
        return SCDetectU32Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn serial_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    SCDetectU32Free(ctx);
}

unsafe extern "C" fn revision_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_REVISION_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_REVISION_BUFFER_ID,
    )
    .is_null()
    {
        revision_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn revision_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_revision(tx) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn revision_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn protocol_version_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_PROTOCOL_VERSION_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_PROTOCOL_VERSION_BUFFER_ID,
    )
    .is_null()
    {
        protocol_version_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn protocol_version_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_protocol_version(tx, flags.into()) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn protocol_version_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn product_code_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_PRODUCT_CODE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_PRODUCT_CODE_BUFFER_ID,
    )
    .is_null()
    {
        product_code_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn product_code_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(v) = tx_get_product_code(tx) {
        return SCDetectU16Match(v, ctx);
    }
    return 0;
}

unsafe extern "C" fn product_code_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn identity_status_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_IDENTITY_STATUS_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_IDENTITY_STATUS_BUFFER_ID,
    )
    .is_null()
    {
        identity_status_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn identity_status_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(v) = tx_get_identity_status(tx) {
        return SCDetectU16Match(v, ctx);
    }
    return 0;
}

unsafe extern "C" fn identity_status_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn device_type_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_DEVICE_TYPE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_DEVICE_TYPE_BUFFER_ID,
    )
    .is_null()
    {
        device_type_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn device_type_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(v) = tx_get_device_type(tx) {
        return SCDetectU16Match(v, ctx);
    }
    return 0;
}

unsafe extern "C" fn device_type_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn command_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = parse_command(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_COMMAND_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_COMMAND_BUFFER_ID,
    )
    .is_null()
    {
        command_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

fn tx_get_command(tx: &EnipTransaction, direction: u8) -> Option<u16> {
    let direction: Direction = direction.into();
    if direction == Direction::ToServer {
        if let Some(req) = &tx.request {
            return Some(req.header.cmd);
        }
    } else if let Some(resp) = &tx.response {
        return Some(resp.header.cmd);
    }
    return None;
}

unsafe extern "C" fn command_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(v) = tx_get_command(tx, flags) {
        return SCDetectU16Match(v, ctx);
    }
    return 0;
}

unsafe extern "C" fn command_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn cip_status_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU8Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_CIP_STATUS_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_CIP_STATUS_BUFFER_ID,
    )
    .is_null()
    {
        cip_status_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn cip_status_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    return enip_tx_has_cip_status(tx, ctx);
}

unsafe extern "C" fn cip_status_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Free(ctx);
}

unsafe extern "C" fn cip_instance_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU32ArrayParse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_CIP_INSTANCE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_CIP_INSTANCE_BUFFER_ID,
    )
    .is_null()
    {
        cip_instance_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn cip_instance_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    return enip_tx_has_cip_segment(tx, ctx, 9);
}

unsafe extern "C" fn cip_instance_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintArrayData<u32>);
    SCDetectU32ArrayFree(ctx);
}

unsafe extern "C" fn cip_extendedstatus_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_ENIP_CIP_EXTENDEDSTATUS_KW_ID,
        ctx as *mut SigMatchCtx,
        G_ENIP_CIP_EXTENDEDSTATUS_BUFFER_ID,
    )
    .is_null()
    {
        cip_extendedstatus_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn cip_extendedstatus_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, EnipTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    return enip_tx_has_cip_extendedstatus(tx, ctx);
}

unsafe extern "C" fn cip_extendedstatus_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

pub unsafe extern "C" fn product_name_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_ENIP_PRODUCT_NAME_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn product_name_get_data(
    tx: *const c_void, _flow_flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, EnipTransaction);
    if let Some(ref response) = tx.response {
        if let EnipPayload::ListIdentity(lip) = &response.payload {
            if !lip.is_empty() {
                if let EnipItemPayload::Identity(li) = &lip[0].payload {
                    *buffer = li.product_name.as_ptr();
                    *buffer_len = li.product_name.len() as u32;
                    return true;
                }
            }
        }
    }
    *buffer = std::ptr::null();
    *buffer_len = 0;
    return false;
}

pub unsafe extern "C" fn service_name_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_ENIP) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_ENIP_SERVICE_NAME_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn service_name_get_data(
    tx: *const c_void, _flow_flags: u8, buffer: *mut *const u8, buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, EnipTransaction);
    if let Some(ref response) = tx.response {
        if let EnipPayload::ListServices(lsp) = &response.payload {
            if !lsp.is_empty() {
                if let EnipItemPayload::Services(ls) = &lsp[0].payload {
                    *buffer = ls.service_name.as_ptr();
                    *buffer_len = ls.service_name.len() as u32;
                    return true;
                }
            }
        }
    }
    *buffer = std::ptr::null();
    *buffer_len = 0;
    return false;
}

unsafe extern "C" fn enip_status_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = EnipStatus::list_values(jsb);
}

unsafe extern "C" fn enip_command_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = EnipCommand::list_values(jsb);
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectEnipRegister() {
    let kw = SCSigTableAppLiteElmt {
        name: b"cip_service\0".as_ptr() as *const libc::c_char,
        desc: b"match on CIP Service, and optionnally class and attribute\0".as_ptr()
            as *const libc::c_char,
        url: b"/rules/enip-keyword.html#cip-service\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(cipservice_match),
        Setup: Some(cipservice_setup),
        Free: Some(cipservice_free),
        flags: 0,
    };
    G_ENIP_CIPSERVICE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_CIPSERVICE_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"cip\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.capabilities\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP capabilities\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-capabilities\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(capabilities_match),
        Setup: Some(capabilities_setup),
        Free: Some(capabilities_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_ENIP_CAPABILITIES_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_CAPABILITIES_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.capabilities\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.cip_attribute\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP cip_attribute\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-cip-attribute\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(cip_attribute_match),
        Setup: Some(cip_attribute_setup),
        Free: Some(cip_attribute_free),
        flags: SIGMATCH_INFO_UINT32 | SIGMATCH_INFO_MULTI_UINT,
    };
    G_ENIP_CIP_ATTRIBUTE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_CIP_ATTRIBUTE_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.cip_attribute\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.cip_class\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP cip_class\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-cip-class\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(cip_class_match),
        Setup: Some(cip_class_setup),
        Free: Some(cip_class_free),
        flags: SIGMATCH_INFO_UINT32 | SIGMATCH_INFO_MULTI_UINT,
    };
    G_ENIP_CIP_CLASS_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_CIP_CLASS_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.cip_class\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.vendor_id\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP vendor_id\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-vendor-id\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(vendor_id_match),
        Setup: Some(vendor_id_setup),
        Free: Some(vendor_id_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_ENIP_VENDOR_ID_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_VENDOR_ID_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.vendor_id\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.status\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP status\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-status\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(status_match),
        Setup: Some(status_setup),
        Free: Some(status_free),
        flags: SIGMATCH_INFO_UINT32 | SIGMATCH_INFO_ENUM_UINT,
    };
    G_ENIP_STATUS_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordJsonInfoRegister(G_ENIP_STATUS_KW_ID, Some(enip_status_list_values));

    G_ENIP_STATUS_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.status\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.state\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP state\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-state\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(state_match),
        Setup: Some(state_setup),
        Free: Some(state_free),
        flags: SIGMATCH_INFO_UINT8,
    };
    G_ENIP_STATE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_STATE_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.state\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.serial\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP serial\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-serial\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(serial_match),
        Setup: Some(serial_setup),
        Free: Some(serial_free),
        flags: SIGMATCH_INFO_UINT32,
    };
    G_ENIP_SERIAL_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_SERIAL_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.serial\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.revision\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP revision\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-revision\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(revision_match),
        Setup: Some(revision_setup),
        Free: Some(revision_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_ENIP_REVISION_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_REVISION_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.revision\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.protocol_version\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP protocol_version\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-protocol-version\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(protocol_version_match),
        Setup: Some(protocol_version_setup),
        Free: Some(protocol_version_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_ENIP_PROTOCOL_VERSION_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_PROTOCOL_VERSION_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.protocol_version\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.product_code\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP product_code\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-product-code\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(product_code_match),
        Setup: Some(product_code_setup),
        Free: Some(product_code_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_ENIP_PRODUCT_CODE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_PRODUCT_CODE_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.product_code\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip_command\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP command\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-command\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(command_match),
        Setup: Some(command_setup),
        Free: Some(command_free),
        flags: SIGMATCH_INFO_UINT16 | SIGMATCH_INFO_ENUM_UINT,
    };
    G_ENIP_COMMAND_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordJsonInfoRegister(G_ENIP_COMMAND_KW_ID, Some(enip_command_list_values));

    G_ENIP_COMMAND_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.command\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.identity_status\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP identity_status\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-identity-status\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(identity_status_match),
        Setup: Some(identity_status_setup),
        Free: Some(identity_status_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_ENIP_IDENTITY_STATUS_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_IDENTITY_STATUS_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.identity_status\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.device_type\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP device_type\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-device-type\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(device_type_match),
        Setup: Some(device_type_setup),
        Free: Some(device_type_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_ENIP_DEVICE_TYPE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_DEVICE_TYPE_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.device_type\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.cip_status\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP cip_status\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-cip-status\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(cip_status_match),
        Setup: Some(cip_status_setup),
        Free: Some(cip_status_free),
        flags: SIGMATCH_INFO_UINT8,
    };
    G_ENIP_CIP_STATUS_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_CIP_STATUS_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.cip_status\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.cip_instance\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP cip_instance\0".as_ptr() as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-cip-instance\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(cip_instance_match),
        Setup: Some(cip_instance_setup),
        Free: Some(cip_instance_free),
        flags: SIGMATCH_INFO_UINT32 | SIGMATCH_INFO_MULTI_UINT,
    };
    G_ENIP_CIP_INSTANCE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_CIP_INSTANCE_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.cip_instance\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"enip.cip_extendedstatus\0".as_ptr() as *const libc::c_char,
        desc: b"rules for detecting EtherNet/IP cip_extendedstatus\0".as_ptr()
            as *const libc::c_char,
        url: b"/rules/enip-keyword.html#enip-cip-extendedstatus\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(cip_extendedstatus_match),
        Setup: Some(cip_extendedstatus_setup),
        Free: Some(cip_extendedstatus_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_ENIP_CIP_EXTENDEDSTATUS_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_ENIP_CIP_EXTENDEDSTATUS_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"enip.cip_extendedstatus\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SigTableElmtStickyBuffer {
        name: String::from("enip.product_name"),
        desc: String::from("sticky buffer to match EtherNet/IP product name"),
        url: String::from("/rules/enip-keyword.html#enip-product-name"),
        setup: product_name_setup,
    };
    let _g_enip_product_name_kw_id = helper_keyword_register_sticky_buffer(&kw);
    G_ENIP_PRODUCT_NAME_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"enip.product_name\0".as_ptr() as *const libc::c_char,
        b"ENIP product name\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(product_name_get_data),
    );
    let kw = SigTableElmtStickyBuffer {
        name: String::from("enip.service_name"),
        desc: String::from("sticky buffer to match EtherNet/IP service name"),
        url: String::from("/rules/enip-keyword.html#enip-service-name"),
        setup: service_name_setup,
    };
    let _g_enip_service_name_kw_id = helper_keyword_register_sticky_buffer(&kw);
    G_ENIP_SERVICE_NAME_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"enip.service_name\0".as_ptr() as *const libc::c_char,
        b"ENIP service name\0".as_ptr() as *const libc::c_char,
        ALPROTO_ENIP,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(service_name_get_data),
    );
}

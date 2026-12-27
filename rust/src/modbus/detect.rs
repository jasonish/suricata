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

use super::modbus::{ModbusTransaction, ALPROTO_MODBUS};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_parse_uint_enum, DetectUintData, SCDetectU16Free, SCDetectU16Match, SCDetectU16Parse,
    SCDetectU8Free, SCDetectU8Match, SCDetectU8Parse,
};
use crate::detect::{
    EnumString, SIGMATCH_INFO_ENUM_UINT, SIGMATCH_INFO_UINT16, SIGMATCH_INFO_UINT8,
};
use crate::direction::Direction;
use crate::jsonbuilder::JsonBuilder;
use lazy_static::lazy_static;
use regex::Regex;
use sawp_modbus::{AccessType, CodeCategory, Data, Flags, FunctionCode, Message, Read, Write};
use std::ffi::CStr;
use std::ops::{Range, RangeInclusive};
use std::os::raw::{c_char, c_int, c_void};
use std::str::FromStr;
use suricata_sys::sys::{
    AppProto, DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectHelperBufferProgressRegister,
    SCDetectHelperKeywordJsonInfoRegister, SCDetectHelperKeywordRegister,
    SCDetectSignatureSetAppProto, SCJsonBuilder, SCSigMatchAppendSMToList, SCSigTableAppLiteElmt,
    SigMatchCtx, Signature,
};

/// Intermediary function between the C code and the parsing functions.
unsafe extern "C" fn modbus_parse(c_arg: *const c_char) -> *mut c_void {
    if c_arg.is_null() {
        return std::ptr::null_mut();
    }
    if let Ok(arg) = CStr::from_ptr(c_arg).to_str() {
        match parse_unit_id(arg)
            .or_else(|_| parse_function(arg))
            .or_else(|_| parse_access(arg))
        {
            Ok(detect) => return Box::into_raw(Box::new(detect)) as *mut c_void,
            Err(()) => return std::ptr::null_mut(),
        }
    }
    std::ptr::null_mut()
}

static mut G_MODBUS_KW_ID: u16 = 0;
static mut G_MODBUS_BUFFER_ID: c_int = 0;

unsafe extern "C" fn modbus_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS as AppProto) != 0 {
        return -1;
    }
    let ctx = modbus_parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_BUFFER_ID,
    )
    .is_null()
    {
        modbus_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn modbus_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectModbusRust);
    return modbus_inspect(tx, ctx);
}

unsafe extern "C" fn modbus_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectModbusRust);
    std::mem::drop(Box::from_raw(ctx));
}

static mut G_MODBUS_UNIT_ID_KW_ID: u16 = 0;
static mut G_MODBUS_UNIT_ID_BUFFER_ID: c_int = 0;
static mut G_MODBUS_TRANSACTION_ID_KW_ID: u16 = 0;
static mut G_MODBUS_TRANSACTION_ID_BUFFER_ID: c_int = 0;
static mut G_MODBUS_PROTOCOL_ID_KW_ID: u16 = 0;
static mut G_MODBUS_PROTOCOL_ID_BUFFER_ID: c_int = 0;
static mut G_MODBUS_FUNCTION_KW_ID: u16 = 0;
static mut G_MODBUS_FUNCTION_BUFFER_ID: c_int = 0;
static mut G_MODBUS_SUBFUNCTION_KW_ID: u16 = 0;
static mut G_MODBUS_SUBFUNCTION_BUFFER_ID: c_int = 0;
static mut G_MODBUS_EXCEPTION_CODE_KW_ID: u16 = 0;
static mut G_MODBUS_EXCEPTION_CODE_BUFFER_ID: c_int = 0;
static mut G_MODBUS_READ_ADDRESS_KW_ID: u16 = 0;
static mut G_MODBUS_READ_ADDRESS_BUFFER_ID: c_int = 0;
static mut G_MODBUS_READ_QUANTITY_KW_ID: u16 = 0;
static mut G_MODBUS_READ_QUANTITY_BUFFER_ID: c_int = 0;
static mut G_MODBUS_WRITE_ADDRESS_KW_ID: u16 = 0;
static mut G_MODBUS_WRITE_ADDRESS_BUFFER_ID: c_int = 0;
static mut G_MODBUS_WRITE_QUANTITY_KW_ID: u16 = 0;
static mut G_MODBUS_WRITE_QUANTITY_BUFFER_ID: c_int = 0;
static mut G_MODBUS_WRITE_VALUE_KW_ID: u16 = 0;
static mut G_MODBUS_WRITE_VALUE_BUFFER_ID: c_int = 0;

/// Get the message matching the direction of the packet under inspection:
/// the request for to-server, the response for to-client.
fn tx_get_message(tx: &ModbusTransaction, direction: u8) -> Option<&Message> {
    let direction: Direction = direction.into();
    if direction == Direction::ToServer {
        return tx.request.as_ref();
    }
    return tx.response.as_ref();
}

unsafe extern "C" fn unit_id_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = SCDetectU8Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_UNIT_ID_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_UNIT_ID_BUFFER_ID,
    )
    .is_null()
    {
        unit_id_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn unit_id_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    if let Some(msg) = tx_get_message(tx, flags) {
        return SCDetectU8Match(msg.unit_id, ctx);
    }
    return 0;
}

unsafe extern "C" fn unit_id_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Free(ctx);
}

unsafe extern "C" fn transaction_id_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_TRANSACTION_ID_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_TRANSACTION_ID_BUFFER_ID,
    )
    .is_null()
    {
        transaction_id_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn transaction_id_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(msg) = tx_get_message(tx, flags) {
        return SCDetectU16Match(msg.transaction_id, ctx);
    }
    return 0;
}

unsafe extern "C" fn transaction_id_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn protocol_id_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_PROTOCOL_ID_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_PROTOCOL_ID_BUFFER_ID,
    )
    .is_null()
    {
        protocol_id_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn protocol_id_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(msg) = tx_get_message(tx, flags) {
        return SCDetectU16Match(msg.protocol_id, ctx);
    }
    return 0;
}

unsafe extern "C" fn protocol_id_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe fn function_parse(raw: *const c_char) -> *mut DetectUintData<u8> {
    let raw: &CStr = CStr::from_ptr(raw); //unsafe
    if let Ok(s) = raw.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u8, ModbusFunctionCode>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

unsafe fn subfunction_parse(raw: *const c_char) -> *mut DetectUintData<u16> {
    let raw: &CStr = CStr::from_ptr(raw); //unsafe
    if let Ok(s) = raw.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u16, ModbusDiagnosticSubfunction>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

unsafe fn exception_code_parse(raw: *const c_char) -> *mut DetectUintData<u8> {
    let raw: &CStr = CStr::from_ptr(raw); //unsafe
    if let Ok(s) = raw.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u8, ModbusExceptionCode>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

unsafe extern "C" fn function_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = function_parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_FUNCTION_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_FUNCTION_BUFFER_ID,
    )
    .is_null()
    {
        function_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn function_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    if let Some(val) = tx_get_function(tx, flags) {
        return SCDetectU8Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn function_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Free(ctx);
}

unsafe extern "C" fn function_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = ModbusFunctionCode::list_values(jsb);
}

unsafe extern "C" fn subfunction_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = subfunction_parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_SUBFUNCTION_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_SUBFUNCTION_BUFFER_ID,
    )
    .is_null()
    {
        subfunction_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn subfunction_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_subfunction(tx, flags) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn subfunction_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn subfunction_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = ModbusDiagnosticSubfunction::list_values(jsb);
}

unsafe extern "C" fn exception_code_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = exception_code_parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_EXCEPTION_CODE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_EXCEPTION_CODE_BUFFER_ID,
    )
    .is_null()
    {
        exception_code_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn exception_code_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    if let Some(val) = tx_get_exception_code(tx, flags) {
        return SCDetectU8Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn exception_code_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Free(ctx);
}

unsafe extern "C" fn exception_code_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = ModbusExceptionCode::list_values(jsb);
}

unsafe extern "C" fn read_address_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_READ_ADDRESS_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_READ_ADDRESS_BUFFER_ID,
    )
    .is_null()
    {
        read_address_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn read_address_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_read_address(tx, flags) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn read_address_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn read_quantity_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_READ_QUANTITY_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_READ_QUANTITY_BUFFER_ID,
    )
    .is_null()
    {
        read_quantity_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn read_quantity_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_read_quantity(tx, flags) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn read_quantity_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn write_address_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_WRITE_ADDRESS_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_WRITE_ADDRESS_BUFFER_ID,
    )
    .is_null()
    {
        write_address_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn write_address_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_write_address(tx, flags) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn write_address_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn write_quantity_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_WRITE_QUANTITY_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_WRITE_QUANTITY_BUFFER_ID,
    )
    .is_null()
    {
        write_quantity_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn write_quantity_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_write_quantity(tx, flags) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn write_quantity_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

unsafe extern "C" fn write_value_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_MODBUS) != 0 {
        return -1;
    }
    let ctx = SCDetectU16Parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_MODBUS_WRITE_VALUE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_MODBUS_WRITE_VALUE_BUFFER_ID,
    )
    .is_null()
    {
        write_value_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn write_value_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, ModbusTransaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    if let Some(val) = tx_get_write_value(tx, flags) {
        return SCDetectU16Match(val, ctx);
    }
    return 0;
}

unsafe extern "C" fn write_value_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    // Just unbox...
    let ctx = cast_pointer!(ctx, DetectUintData<u16>);
    SCDetectU16Free(ctx);
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectModbusRegister() {
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus\0".as_ptr() as *const libc::c_char,
        desc: b"match on various properties of Modbus requests\0".as_ptr() as *const libc::c_char,
        url: b"/rules/modbus-keyword.html#modbus-keyword\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(modbus_match),
        Setup: Some(modbus_setup),
        Free: Some(modbus_free),
        flags: 0,
    };
    G_MODBUS_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus\0".as_ptr() as *const libc::c_char,
        ALPROTO_MODBUS as AppProto,
        STREAM_TOSERVER,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.unit_id\0".as_ptr() as *const c_char,
        desc: b"match on Modbus unit identifier\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-unit-id\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(unit_id_match),
        Setup: Some(unit_id_setup),
        Free: Some(unit_id_free),
        flags: SIGMATCH_INFO_UINT8,
    };
    G_MODBUS_UNIT_ID_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_UNIT_ID_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.unit_id\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.transaction_id\0".as_ptr() as *const c_char,
        desc: b"match on Modbus transaction identifier\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-transaction-id\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(transaction_id_match),
        Setup: Some(transaction_id_setup),
        Free: Some(transaction_id_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_MODBUS_TRANSACTION_ID_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_TRANSACTION_ID_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.transaction_id\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.protocol_id\0".as_ptr() as *const c_char,
        desc: b"match on Modbus protocol identifier\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-protocol-id\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(protocol_id_match),
        Setup: Some(protocol_id_setup),
        Free: Some(protocol_id_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_MODBUS_PROTOCOL_ID_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_PROTOCOL_ID_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.protocol_id\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.function\0".as_ptr() as *const c_char,
        desc: b"match on Modbus function code\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-function\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(function_match),
        Setup: Some(function_setup),
        Free: Some(function_free),
        flags: SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
    };
    G_MODBUS_FUNCTION_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordJsonInfoRegister(G_MODBUS_FUNCTION_KW_ID, Some(function_list_values));
    G_MODBUS_FUNCTION_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.function\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.subfunction\0".as_ptr() as *const c_char,
        desc: b"match on Modbus diagnostic subfunction code\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-subfunction\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(subfunction_match),
        Setup: Some(subfunction_setup),
        Free: Some(subfunction_free),
        flags: SIGMATCH_INFO_UINT16 | SIGMATCH_INFO_ENUM_UINT,
    };
    G_MODBUS_SUBFUNCTION_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordJsonInfoRegister(
        G_MODBUS_SUBFUNCTION_KW_ID,
        Some(subfunction_list_values),
    );
    G_MODBUS_SUBFUNCTION_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.subfunction\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.exception_code\0".as_ptr() as *const c_char,
        desc: b"match on Modbus exception code in error responses\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-exception-code\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(exception_code_match),
        Setup: Some(exception_code_setup),
        Free: Some(exception_code_free),
        flags: SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
    };
    G_MODBUS_EXCEPTION_CODE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordJsonInfoRegister(
        G_MODBUS_EXCEPTION_CODE_KW_ID,
        Some(exception_code_list_values),
    );
    G_MODBUS_EXCEPTION_CODE_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.exception_code\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.read.address\0".as_ptr() as *const c_char,
        desc: b"match on address of Modbus read requests\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-read-address\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(read_address_match),
        Setup: Some(read_address_setup),
        Free: Some(read_address_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_MODBUS_READ_ADDRESS_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_READ_ADDRESS_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.read.address\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.read.quantity\0".as_ptr() as *const c_char,
        desc: b"match on quantity of Modbus read requests\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-read-quantity\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(read_quantity_match),
        Setup: Some(read_quantity_setup),
        Free: Some(read_quantity_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_MODBUS_READ_QUANTITY_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_READ_QUANTITY_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.read.quantity\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.write.address\0".as_ptr() as *const c_char,
        desc: b"match on address of Modbus write accesses\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-write-address\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(write_address_match),
        Setup: Some(write_address_setup),
        Free: Some(write_address_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_MODBUS_WRITE_ADDRESS_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_WRITE_ADDRESS_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.write.address\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.write.quantity\0".as_ptr() as *const c_char,
        desc: b"match on quantity of Modbus multiple-write requests\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-write-quantity\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(write_quantity_match),
        Setup: Some(write_quantity_setup),
        Free: Some(write_quantity_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_MODBUS_WRITE_QUANTITY_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_WRITE_QUANTITY_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.write.quantity\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    let kw = SCSigTableAppLiteElmt {
        name: b"modbus.write.value\0".as_ptr() as *const c_char,
        desc: b"match on value of Modbus single-write accesses\0".as_ptr() as *const c_char,
        url: b"/rules/modbus-keyword.html#modbus-write-value\0".as_ptr() as *const c_char,
        AppLayerTxMatch: Some(write_value_match),
        Setup: Some(write_value_setup),
        Free: Some(write_value_free),
        flags: SIGMATCH_INFO_UINT16,
    };
    G_MODBUS_WRITE_VALUE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_MODBUS_WRITE_VALUE_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"modbus.write.value\0".as_ptr() as *const c_char,
        ALPROTO_MODBUS,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
}

#[cfg(test)]
use crate::{applayer::{AppLayerResult, AppLayerResultRust}, detect::uint::DetectUintMode};
include!("keywords.rs");

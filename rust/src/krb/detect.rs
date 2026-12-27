/* Copyright (C) 2018 Open Information Security Foundation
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

// written by Pierre Chifflier  <chifflier@wzdftpd.net>

use crate::krb::krb5::KRB5Transaction;
use suricata_sys::sys::AppProtoEnum::ALPROTO_KRB5;
use suricata_sys::sys::{
    AppProto, DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectBufferSetActiveList,
    SCDetectHelperBufferProgressRegister, SCDetectHelperKeywordAliasRegister,
    SCDetectHelperKeywordJsonInfoRegister, SCDetectHelperKeywordRegister,
    SCDetectHelperMultiBufferProgressMpmRegister, SCDetectSignatureSetAppProto, SCJsonBuilder,
    SCSigMatchAppendSMToList, SCSigTableAppLiteElmt, SigMatchCtx, Signature,
};

use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_parse_uint, detect_parse_uint_enum, DetectUintData, SCDetectU32Free, SCDetectU32Match,
};
use crate::detect::{
    helper_keyword_register_multi_buffer, EnumString, SigTableElmtStickyBuffer,
    SIGMATCH_INFO_ENUM_UINT, SIGMATCH_INFO_UINT32,
};
use crate::jsonbuilder::JsonBuilder;
use super::ticket::{detect_parse_encryption, DetectKrb5TicketEncryptionData};
pub use super::ticket::Krb5MessageType;

use std::ffi::{c_int, CStr};
use std::os::raw::c_void;

unsafe extern "C" fn krb5_cname_get_data(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buffer: *mut *const u8,
    buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, KRB5Transaction);
    if let Some(ref s) = tx.cname {
        if (i as usize) < s.name_string.len() {
            let value = &s.name_string[i as usize];
            *buffer = value.as_ptr();
            *buffer_len = value.len() as u32;
            return true;
        }
    }
    false
}

unsafe extern "C" fn krb5_sname_get_data(
    _de: *mut DetectEngineThreadCtx, tx: *const c_void, _flags: u8, i: u32, buffer: *mut *const u8,
    buffer_len: *mut u32,
) -> bool {
    let tx = cast_pointer!(tx, KRB5Transaction);
    if let Some(ref s) = tx.sname {
        if (i as usize) < s.name_string.len() {
            let value = &s.name_string[i as usize];
            *buffer = value.as_ptr();
            *buffer_len = value.len() as u32;
            return true;
        }
    }
    false
}

unsafe extern "C" fn krb5_detect_encryption_parse(
    ustr: *const std::os::raw::c_char,
) -> *mut DetectKrb5TicketEncryptionData {
    let ft_name: &CStr = CStr::from_ptr(ustr); //unsafe
    if let Ok(s) = ft_name.to_str() {
        if let Ok((_, ctx)) = detect_parse_encryption(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

unsafe extern "C" fn krb5_ticket_encryption_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, KRB5Transaction);
    let ctx = cast_pointer!(ctx, DetectKrb5TicketEncryptionData);
    i32::from(tx.ticket_etype.is_some_and(|value| ctx.matches(value)))
}

static mut G_KRB5_MSG_TYPE_KW_ID: u16 = 0;
static mut G_KRB5_GENERIC_BUFFER_ID: c_int = 0;
static mut G_KRB5_ERR_CODE_KW_ID: u16 = 0;
static mut G_KRB5_CNAME_BUFFER_ID: c_int = 0;
static mut G_KRB5_SNAME_BUFFER_ID: c_int = 0;
static mut G_KRB5_TICKET_ENCRYPTION_KW_ID: u16 = 0;
static mut G_KRB5_TICKET_ENCRYPTION_BUFFER_ID: c_int = 0;

unsafe extern "C" fn krb5_parse_msg_type(
    ustr: *const std::os::raw::c_char,
) -> *mut DetectUintData<u32> {
    let ft_name: &CStr = CStr::from_ptr(ustr); //unsafe
    if let Ok(s) = ft_name.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u32, Krb5MessageType>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

unsafe extern "C" fn krb5_msg_type_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_KRB5 as AppProto) != 0 {
        return -1;
    }
    let ctx = krb5_parse_msg_type(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_KRB5_MSG_TYPE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_KRB5_GENERIC_BUFFER_ID,
    )
    .is_null()
    {
        krb5_msg_type_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn krb5_msg_type_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, KRB5Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    // kerberos_parser crate defines MessageType as u32 and not u8...
    return SCDetectU32Match(tx.msg_type.0, ctx);
}

unsafe extern "C" fn krb5_msg_type_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    SCDetectU32Free(ctx);
}

unsafe extern "C" fn krb5_parse_err_code(
    ustr: *const std::os::raw::c_char,
) -> *mut DetectUintData<u32> {
    let ft_name: &CStr = CStr::from_ptr(ustr); //unsafe
    if let Ok(s) = ft_name.to_str() {
        // maybe we should own enumeration
        if let Ok((_, ctx)) = detect_parse_uint::<u32>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed) as *mut _;
        }
    }
    return std::ptr::null_mut();
}

unsafe extern "C" fn krb5_err_code_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_KRB5 as AppProto) != 0 {
        return -1;
    }
    let ctx = krb5_parse_err_code(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_KRB5_ERR_CODE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_KRB5_GENERIC_BUFFER_ID,
    )
    .is_null()
    {
        krb5_err_code_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn krb5_err_code_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, KRB5Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    match tx.error_code {
        Some(ref e) => SCDetectU32Match(e.0 as u32, ctx),
        None => 0,
    }
}

unsafe extern "C" fn krb5_err_code_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintData<u32>);
    SCDetectU32Free(ctx);
}

unsafe extern "C" fn krb5_sname_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_KRB5 as AppProto) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_KRB5_SNAME_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn krb5_cname_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const std::os::raw::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_KRB5 as AppProto) != 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de, s, G_KRB5_CNAME_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

unsafe extern "C" fn krb5_ticket_encryption_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_KRB5 as AppProto) != 0 {
        return -1;
    }
    let ctx = krb5_detect_encryption_parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_KRB5_TICKET_ENCRYPTION_KW_ID,
        ctx as *mut SigMatchCtx,
        G_KRB5_TICKET_ENCRYPTION_BUFFER_ID,
    )
    .is_null()
    {
        krb5_ticket_encryption_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn krb5_ticket_encryption_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectKrb5TicketEncryptionData);
    std::mem::drop(Box::from_raw(ctx));
}

unsafe extern "C" fn krb5_msg_type_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = Krb5MessageType::list_values(jsb);
}

#[no_mangle]
pub unsafe extern "C" fn SCDetectKrb5Register() {
    let kw = SCSigTableAppLiteElmt {
        name: b"krb5_msg_type\0".as_ptr() as *const libc::c_char,
        desc: b"match Kerberos 5 message type\0".as_ptr() as *const libc::c_char,
        url: b"/rules/kerberos-keywords.html#krb5-msg-type\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(krb5_msg_type_match),
        Setup: Some(krb5_msg_type_setup),
        Free: Some(krb5_msg_type_free),
        flags: SIGMATCH_INFO_ENUM_UINT | SIGMATCH_INFO_UINT32,
    };
    G_KRB5_MSG_TYPE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordJsonInfoRegister(G_KRB5_MSG_TYPE_KW_ID, Some(krb5_msg_type_list_values));

    G_KRB5_GENERIC_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"krb5_generic\0".as_ptr() as *const libc::c_char,
        ALPROTO_KRB5 as AppProto,
        STREAM_TOCLIENT | STREAM_TOSERVER,
        1,
    );

    let kw = SCSigTableAppLiteElmt {
        name: b"krb5_err_code\0".as_ptr() as *const libc::c_char,
        desc: b"match Kerberos 5 error code\0".as_ptr() as *const libc::c_char,
        url: b"/rules/kerberos-keywords.html#krb5-err-code\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(krb5_err_code_match),
        Setup: Some(krb5_err_code_setup),
        Free: Some(krb5_err_code_free),
        flags: SIGMATCH_INFO_UINT32,
    };
    G_KRB5_ERR_CODE_KW_ID = SCDetectHelperKeywordRegister(&kw);

    let kw = SigTableElmtStickyBuffer {
        name: String::from("krb5.sname"),
        desc: String::from("sticky buffer to match on Kerberos 5 server name"),
        url: String::from("/rules/kerberos-keywords.html#krb5-sname"),
        setup: krb5_sname_setup,
    };
    let krb5_sname_hdr_kw_id = helper_keyword_register_multi_buffer(&kw);
    G_KRB5_SNAME_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"krb5_sname\0".as_ptr() as *const libc::c_char,
        b"krb5_sname\0".as_ptr() as *const libc::c_char,
        ALPROTO_KRB5 as AppProto,
        STREAM_TOCLIENT,
        Some(krb5_sname_get_data),
        1,
    );
    SCDetectHelperKeywordAliasRegister(
        krb5_sname_hdr_kw_id,
        b"krb5_sname\0".as_ptr() as *const libc::c_char,
    );

    let kw = SigTableElmtStickyBuffer {
        name: String::from("krb5.cname"),
        desc: String::from("sticky buffer to match on Kerberos 5 client name"),
        url: String::from("/rules/kerberos-keywords.html#krb5-cname"),
        setup: krb5_cname_setup,
    };
    let krb5_cname_hdr_kw_id = helper_keyword_register_multi_buffer(&kw);
    G_KRB5_CNAME_BUFFER_ID = SCDetectHelperMultiBufferProgressMpmRegister(
        b"krb5_cname\0".as_ptr() as *const libc::c_char,
        b"krb5_cname\0".as_ptr() as *const libc::c_char,
        ALPROTO_KRB5 as AppProto,
        STREAM_TOCLIENT,
        Some(krb5_cname_get_data),
        1,
    );
    SCDetectHelperKeywordAliasRegister(
        krb5_cname_hdr_kw_id,
        b"krb5_cname\0".as_ptr() as *const libc::c_char,
    );

    let kw = SCSigTableAppLiteElmt {
        name: b"krb5.ticket_encryption\0".as_ptr() as *const libc::c_char,
        desc: b"match Kerberos 5 ticket encryption\0".as_ptr() as *const libc::c_char,
        url: b"/rules/kerberos-keywords.html#krb5-ticket-encryption\0".as_ptr()
            as *const libc::c_char,
        AppLayerTxMatch: Some(krb5_ticket_encryption_match),
        Setup: Some(krb5_ticket_encryption_setup),
        Free: Some(krb5_ticket_encryption_free),
        flags: 0,
    };
    G_KRB5_TICKET_ENCRYPTION_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_KRB5_TICKET_ENCRYPTION_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"krb5_ticket_encryption\0".as_ptr() as *const libc::c_char,
        ALPROTO_KRB5 as AppProto,
        STREAM_TOCLIENT,
        1,
    );
}

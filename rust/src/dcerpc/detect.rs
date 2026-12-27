/* Copyright (C) 2020 Open Information Security Foundation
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

use super::dcerpc::{
    DCERPCState, DCERPCTransaction, ALPROTO_DCERPC, DCERPC_TYPE_REQUEST, DCERPC_TYPE_RESPONSE,
    DCERPC_UUID_ENTRY_FLAG_FF,
};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{detect_match_uint, detect_parse_uint, DetectUintData};
use crate::detect::{helper_keyword_register_sticky_buffer, SigTableElmtStickyBuffer};
use crate::smb::detect::{smb_tx_get_stub_data, smb_tx_match_dce_iface, smb_tx_match_dce_opnum};
use crate::smb::smb::ALPROTO_SMB;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, DetectEngineTransforms, Flow, InspectionBuffer,
    SCDetectBufferSetActiveList, SCDetectHelperBufferMpmRegister,
    SCDetectHelperBufferProgressRegister, SCDetectHelperKeywordAliasRegister,
    SCDetectHelperKeywordRegister, SCDetectRegisterMpmGeneric, SCDetectSignatureSetAppProto,
    SCFlowGetAppProtocol, SCInspectionBufferGet, SCInspectionBufferSetupAndApplyTransforms,
    SCSigMatchAppendSMToList, SCSigTableAppLiteElmt, SigMatchCtx, Signature,
};
use uuid::Uuid;

include!("conditions.rs");

fn match_backuuid(
    tx: &DCERPCTransaction, state: &mut DCERPCState, if_data: &mut DCEIfaceData,
) -> c_int {
    if !state.interface_uuids.is_empty() {
        for uuidentry in &state.interface_uuids {
            // if any_frag is not enabled, we need to match only against the first fragment
            if if_data.any_frag == 0 && (uuidentry.flags & DCERPC_UUID_ENTRY_FLAG_FF == 0) {
                SCLogDebug!("any frag not enabled");
                continue;
            }
            // if the uuid has been rejected(uuidentry->result == 1), we skip to the next uuid
            if !uuidentry.acked || uuidentry.result != 0 {
                SCLogDebug!("Skipping to next UUID");
                continue;
            }

            let mut same = true;
            for i in 0..16 {
                if if_data.if_uuid[i] != uuidentry.uuid[i] {
                    SCLogDebug!("Iface UUID and BINDACK Accepted UUID does not match");
                    same = false;
                    break;
                }
            }
            if !same {
                continue;
            }
            let ctxid = tx.get_req_ctxid();
            if uuidentry.ctxid != ctxid {
                SCLogDebug!("CTX IDs/UUIDs do not match");
                continue;
            }

            if let Some(x) = &if_data.du16 {
                if !detect_match_uint(x, uuidentry.version) {
                    SCLogDebug!("Interface version did not match");
                    continue;
                }
            }

            return 1;
        }
    }

    return 0;
}

unsafe fn dcerpc_tx_match_dce_iface(
    tx: *mut c_void, state: *mut c_void, if_data: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, DCERPCTransaction);
    let state = cast_pointer!(state, DCERPCState);
    let if_data = cast_pointer!(if_data, DCEIfaceData);

    let first_req_seen = tx.get_first_req_seen();
    if first_req_seen == 0 {
        return 0;
    }

    if !(tx.req_cmd == DCERPC_TYPE_REQUEST || tx.resp_cmd == DCERPC_TYPE_RESPONSE) {
        return 0;
    }

    return match_backuuid(tx, state, if_data);
}

unsafe extern "C" fn dcerpc_iface_match(
    _de: *mut DetectEngineThreadCtx, f: *mut crate::flow::Flow, _flags: u8, state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    if SCFlowGetAppProtocol(f) == ALPROTO_DCERPC {
        return dcerpc_tx_match_dce_iface(tx, state, ctx);
    }
    if smb_tx_match_dce_iface(state, tx, ctx) != 1 {
        return 0;
    }

    return 1;
}

unsafe fn dcerpc_iface_parse(carg: *const c_char) -> *mut c_void {
    let arg = match CStr::from_ptr(carg).to_str() {
        Ok(arg) => arg,
        _ => {
            return std::ptr::null_mut();
        }
    };

    match parse_iface_data(arg) {
        Ok(detect) => Box::into_raw(Box::new(detect)) as *mut _,
        Err(_) => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn dcerpc_iface_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_DCERPC) != 0 {
        return -1;
    }
    let ctx = dcerpc_iface_parse(raw);
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_DCERPC_IFACE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_DCERPC_GENERIC_BUFFER_ID,
    )
    .is_null()
    {
        dcerpc_iface_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dcerpc_iface_free(_de: *mut DetectEngineCtx, ptr: *mut c_void) {
    if !ptr.is_null() {
        std::mem::drop(Box::from_raw(ptr as *mut DCEIfaceData));
    }
}

unsafe extern "C" fn dcerpc_tx_match_dce_opnum(tx: *mut c_void, ctx: *const SigMatchCtx) -> c_int {
    let tx = cast_pointer!(tx, DCERPCTransaction);
    let opnum_data = cast_pointer!(ctx, DCEOpnumData);

    let first_req_seen = tx.get_first_req_seen();
    if first_req_seen == 0 {
        return 0;
    }
    let opnum = tx.get_req_opnum();
    i32::from(opnum_data.matches(opnum))
}

unsafe extern "C" fn dcerpc_opnum_parse(carg: *const c_char) -> *mut c_void {
    if let Ok(arg) = CStr::from_ptr(carg).to_str() {
        return match parse_opnum_data(arg) {
            Ok(detect) => Box::into_raw(Box::new(detect)) as *mut _,
            Err(_) => std::ptr::null_mut(),
        };
    }
    return std::ptr::null_mut();
}

unsafe extern "C" fn dcerpc_opnum_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_DCERPC) != 0 {
        return -1;
    }
    let ctx = dcerpc_opnum_parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_DCERPC_OPNUM_KW_ID,
        ctx as *mut SigMatchCtx,
        G_DCERPC_GENERIC_BUFFER_ID,
    )
    .is_null()
    {
        dcerpc_opnum_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    return 0;
}

unsafe extern "C" fn dcerpc_opnum_match(
    _de: *mut DetectEngineThreadCtx, f: *mut crate::flow::Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    if SCFlowGetAppProtocol(f) == ALPROTO_DCERPC {
        return dcerpc_tx_match_dce_opnum(tx, ctx);
    }
    if smb_tx_match_dce_opnum(tx, ctx) != 1 {
        return 0;
    }

    return 1;
}

unsafe extern "C" fn dcerpc_opnum_free(_de: *mut DetectEngineCtx, ptr: *mut c_void) {
    if !ptr.is_null() {
        std::mem::drop(Box::from_raw(ptr as *mut DCEOpnumData));
    }
}

unsafe extern "C" fn dcerpc_stub_data_setup(
    de_ctx: *mut DetectEngineCtx, s: *mut Signature, _str: *const c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_DCERPC) < 0 {
        return -1;
    }
    if SCDetectBufferSetActiveList(de_ctx, s, G_DCERPC_STUB_BUFFER_ID) < 0 {
        return -1;
    }
    return 0;
}

pub const DETECT_CI_FLAGS_DCE_LE: u8 = 1 << 2;
pub const DETECT_CI_FLAGS_DCE_BE: u8 = 1 << 3;

unsafe extern "C" fn dcerpc_tx_get_stub_data(
    det_ctx: *mut DetectEngineThreadCtx, transforms: *const DetectEngineTransforms,
    _flow: *mut Flow, dir: u8, tx: *mut c_void, list_id: c_int,
) -> *mut InspectionBuffer {
    let tx = cast_pointer!(tx, DCERPCTransaction);
    let buffer = SCInspectionBufferGet(det_ctx, list_id);
    if !(*buffer).initialized {
        let (data, data_len) = if (dir & STREAM_TOSERVER) != 0 {
            (
                tx.stub_data_buffer_ts.as_ptr(),
                tx.stub_data_buffer_ts.len() as u32,
            )
        } else {
            (
                tx.stub_data_buffer_tc.as_ptr(),
                tx.stub_data_buffer_tc.len() as u32,
            )
        };
        if tx.endianness > 0 {
            (*buffer).flags |= DETECT_CI_FLAGS_DCE_LE;
        } else {
            (*buffer).flags |= DETECT_CI_FLAGS_DCE_BE;
        }

        SCInspectionBufferSetupAndApplyTransforms(
            det_ctx, list_id, buffer, data, data_len, transforms,
        );
    }
    return buffer;
}

static mut G_DCERPC_OPNUM_KW_ID: u16 = 0;
static mut G_DCERPC_GENERIC_BUFFER_ID: c_int = 0;
static mut G_DCERPC_IFACE_KW_ID: u16 = 0;
static mut G_DCERPC_STUB_BUFFER_ID: c_int = 0;

#[no_mangle]
pub unsafe extern "C" fn SCDetectDcerpcRegister() {
    let kw = SCSigTableAppLiteElmt {
        name: b"dcerpc.opnum\0".as_ptr() as *const libc::c_char,
        desc: b"match on one or many operation numbers within the interface in a DCERPC header\0"
            .as_ptr() as *const libc::c_char,
        url: b"/rules/dcerpc-keywords.html#dcerpc-opnum\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(dcerpc_opnum_match),
        Setup: Some(dcerpc_opnum_setup),
        Free: Some(dcerpc_opnum_free),
        flags: 0,
    };
    G_DCERPC_OPNUM_KW_ID = SCDetectHelperKeywordRegister(&kw);
    G_DCERPC_GENERIC_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"dce_generic\0".as_ptr() as *const libc::c_char,
        ALPROTO_DCERPC,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    _ = SCDetectHelperBufferProgressRegister(
        b"dce_generic\0".as_ptr() as *const libc::c_char,
        ALPROTO_SMB,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        0,
    );
    SCDetectHelperKeywordAliasRegister(
        G_DCERPC_OPNUM_KW_ID,
        b"dce_opnum\0".as_ptr() as *const libc::c_char,
    );

    let kw = SCSigTableAppLiteElmt {
        name: b"dcerpc.iface\0".as_ptr() as *const libc::c_char,
        desc: b"match on the value of the interface UUID in a DCERPC header\0".as_ptr()
            as *const libc::c_char,
        url: b"/rules/dcerpc-keywords.html#dcerpc-iface\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(dcerpc_iface_match),
        Setup: Some(dcerpc_iface_setup),
        Free: Some(dcerpc_iface_free),
        flags: 0,
    };
    G_DCERPC_IFACE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordAliasRegister(
        G_DCERPC_IFACE_KW_ID,
        b"dce_iface\0".as_ptr() as *const libc::c_char,
    );

    let kw_stub = SigTableElmtStickyBuffer {
        name: String::from("dcerpc.stub_data"),
        desc: String::from("match on the stub data in a DCERPC packet"),
        url: String::from("/rules/dcerpc-keywords.html#dcerpc-stub-data"),
        setup: dcerpc_stub_data_setup,
    };
    let stub_kw_id = helper_keyword_register_sticky_buffer(&kw_stub);

    G_DCERPC_STUB_BUFFER_ID = SCDetectRegisterMpmGeneric(
        b"dce_stub_data\0".as_ptr() as *const libc::c_char,
        b"dcerpc stub data\0".as_ptr() as *const libc::c_char,
        ALPROTO_DCERPC,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(dcerpc_tx_get_stub_data),
        0,
    );
    G_DCERPC_STUB_BUFFER_ID = SCDetectHelperBufferMpmRegister(
        b"dce_stub_data\0".as_ptr() as *const libc::c_char,
        b"dcerpc stub data\0".as_ptr() as *const libc::c_char,
        ALPROTO_SMB,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        Some(smb_tx_get_stub_data),
    );
    SCDetectHelperKeywordAliasRegister(
        stub_kw_id,
        b"dce_stub_data\0".as_ptr() as *const libc::c_char,
    );
}

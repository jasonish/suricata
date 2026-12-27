/* Copyright (C) 2020-2026 Open Information Security Foundation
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

use crate::applayer::{self, *};
use crate::conf::{conf_get, get_memval};
use crate::core::{self, *};
use crate::dcerpc::parser;
use crate::direction::{Direction, DIR_BOTH};
use crate::flow::Flow;
use crate::frames::*;
use nom8::error::{Error, ErrorKind};
use nom8::number::Endianness;
use nom8::{Err, IResult, Needed};
use std;
use std::cmp;
use std::collections::VecDeque;
use std::ffi::CString;
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerProtoDetectConfProtoDetectionEnabled, SCAppLayerProtoDetectPMRegisterPatternCSwPP,
};

pub static mut DCERPC_MAX_STUB_SIZE: u32 = 1048576;

// Constant DCERPC UDP Header length
pub const DCERPC_HDR_LEN: u16 = 16;
// FIRST flag set on the packet
pub const DCERPC_UUID_ENTRY_FLAG_FF: u16 = 0x0001;

// Flag bits in connection-oriented PDU header

// Value to indicate first fragment
pub const PFC_FIRST_FRAG: u8 = 0x01;
// Value to indicate last fragment
pub const PFC_LAST_FRAG: u8 = 0x02;
// Cancel was pending at sender
pub const PFC_PENDING_CANCEL: u8 = 0x04;
pub const PFC_RESERVED_1: u8 = 0x08;
// supports concurrent multiplexing of a single connection.
pub const PFC_CONC_MPX: u8 = 0x10;
// only meaningful on `fault' packet; if true, guaranteed
//  call did not execute.
pub const PFC_DID_NOT_EXECUTE: u8 = 0x20;
// `maybe' call semantics requested
pub const PFC_MAYBE: u8 = 0x40;
// if true, a non-nil object UUID was specified in the handle, and
//  is present in the optional object field. If false, the object field
// is omitted.
pub const PFC_OBJECT_UUID: u8 = 0x80;

// Flag bits in first flag field in connectionless PDU header.
pub const PFCL1_RESERVED_01: u8 = 0x01; // Reserved for use by implementations
pub const PFCL1_LASTFRAG: u8 = 0x02; // If set, the PDU is the last fragment
                                     // of a multi-PDU transmission
pub const PFCL1_FRAG: u8 = 0x04; // If set, the PDU is a fragment
                                 // of a multi-PDU transmission
pub const PFCL1_NOFACK: u8 = 0x08; // If set, the receiver is not requested
                                   // to send a `fack' PDU for the fragment
pub const PFCL1_MAYBE: u8 = 0x10; // If set, the PDU is for a `maybe' request
pub const PFCL1_IDEMPOTENT: u8 = 0x20; // If set, the PDU is for
                                       // an idempotent request
pub const PFCL1_BROADCAST: u8 = 0x40; // If set, the PDU is for
                                      // a broadcast request
pub const PFCL1_RESERVED_80: u8 = 0x80; // Reserved for use by implementations

// Flag bits in second flag field in connectionless PDU header.
pub const PFCL2_RESERVED_01: u8 = 0x01; // Reserved for use by implementations
pub const PFCL2_CANCEL_PENDING: u8 = 0x02; // Cancel pending at the call end
pub const PFCL2_RESERVED_04: u8 = 0x04; // Reserved for future use
pub const PFCL2_RESERVED_08: u8 = 0x08; // Reserved for future use
pub const PFCL2_RESERVED_10: u8 = 0x10; // Reserved for future use
pub const PFCL2_RESERVED_20: u8 = 0x20; // Reserved for future use
pub const PFCL2_RESERVED_40: u8 = 0x40; // Reserved for future use
pub const PFCL2_RESERVED_80: u8 = 0x80; // Reserved for future use

pub const REASON_NOT_SPECIFIED: u8 = 0;
pub const TEMPORARY_CONGESTION: u8 = 1;
pub const LOCAL_LIMIT_EXCEEDED: u8 = 2;
pub const CALLED_PADDR_UNKNOWN: u8 = 3; /* not used */
pub const PROTOCOL_VERSION_NOT_SUPPORTED: u8 = 4;
pub const DEFAULT_CONTEXT_NOT_SUPPORTED: u8 = 5; /* not used */
pub const USER_DATA_NOT_READABLE: u8 = 6; /* not used */
pub const NO_PSAP_AVAILABLE: u8 = 7; /* not used */

// DCERPC Header packet types
pub use super::wire::*;

pub(super) static mut DCERPC_MAX_TX: usize = 1024;

pub static mut ALPROTO_DCERPC: AppProto = ALPROTO_UNKNOWN;

#[derive(AppLayerFrameType)]
pub enum DCERPCFrameType {
    Pdu,
    Hdr,
    Data,
}

#[inline(always)]
pub fn cfg_max_stub_size() -> u32 {
    unsafe { DCERPC_MAX_STUB_SIZE }
}

#[derive(Default, Debug)]
pub struct DCERPCTransaction {
    pub id: u64, // internal transaction ID
    pub ctxid: u16,
    pub opnum: u16,
    pub first_request_seen: u8,
    pub min_version: u8,
    pub call_id: u32, // ID to match any request-response pair
    pub frag_cnt_ts: u16,
    pub frag_cnt_tc: u16,
    pub endianness: u8,
    pub stub_data_buffer_ts: Vec<u8>,
    pub stub_data_buffer_tc: Vec<u8>,
    pub stub_data_buffer_reset_ts: bool,
    pub stub_data_buffer_reset_tc: bool,
    pub req_done: bool,
    pub resp_done: bool,
    pub req_lost: bool,
    pub resp_lost: bool,
    pub req_cmd: u8,
    pub resp_cmd: u8,
    pub req_seen: bool,
    pub resp_seen: bool,
    pub activityuuid: Vec<u8>,
    pub seqnum: u32,
    pub tx_data: AppLayerTxData,
}

impl Transaction for DCERPCTransaction {
    fn id(&self) -> u64 {
        self.id
    }
}

impl DCERPCTransaction {
    pub fn new() -> Self {
        return Self {
            stub_data_buffer_ts: Vec::new(),
            stub_data_buffer_tc: Vec::new(),
            activityuuid: Vec::new(),
            req_cmd: DCERPC_TYPE_UNKNOWN,
            resp_cmd: DCERPC_TYPE_UNKNOWN,
            tx_data: AppLayerTxData::new(),
            ..Default::default()
        };
    }

    pub fn get_req_ctxid(&self) -> u16 {
        self.ctxid
    }

    pub fn get_first_req_seen(&self) -> u8 {
        self.first_request_seen
    }

    pub fn get_req_opnum(&self) -> u16 {
        self.opnum
    }
}

#[derive(Default, Debug)]
pub struct DCERPCState {
    pub interface_uuids: Vec<DCERPCUuidEntry>,
    pub transactions: VecDeque<DCERPCTransaction>,
    tx_index_completed: usize,
    pub pad: u8,
    pub padleft: u16,
    pub tx_id: u64,
    ts_gap: bool,
    tc_gap: bool,
    ts_ssn_gap: bool,
    tc_ssn_gap: bool,
    pub flow: Option<*mut Flow>,
    state_data: AppLayerStateData,
}

impl State<DCERPCTransaction> for DCERPCState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&DCERPCTransaction> {
        self.transactions.get(index)
    }
}

impl DCERPCState {
    pub fn new() -> Self {
        return Self {
            ..Default::default()
        };
    }

    fn create_tx(&mut self, hdr: &DCERPCHdr) -> DCERPCTransaction {
        let mut tx = DCERPCTransaction::new();
        let endianness = hdr.packed_drep[0] & 0x10;
        self.tx_id += 1;
        tx.id = self.tx_id;
        tx.call_id = hdr.call_id;
        tx.endianness = endianness;
        if self.transactions.len() > unsafe { DCERPC_MAX_TX } {
            let mut index = self.tx_index_completed;
            for tx_old in &mut self.transactions.range_mut(self.tx_index_completed..) {
                index += 1;
                if !tx_old.req_done || !tx_old.resp_done {
                    tx_old.tx_data.0.updated_tc = true;
                    tx_old.tx_data.0.updated_ts = true;
                    tx_old.req_done = true;
                    tx_old.resp_done = true;
                    break;
                }
            }
            self.tx_index_completed = index;
        }
        tx.min_version = hdr.rpc_vers_minor;
        tx
    }

    pub fn free_tx(&mut self, tx_id: u64) {
        SCLogDebug!("Freeing TX with ID {} TX.ID {}", tx_id, tx_id + 1);
        if let Some(index) = self.transactions.iter().position(|tx| tx.id == tx_id + 1) {
            SCLogDebug!(
                "tx {} progress {}/{}",
                self.transactions[index].id,
                self.transactions[index].req_done,
                self.transactions[index].resp_done
            );
            SCLogDebug!(
                "freeing TX with ID {} TX.ID {} at index {} left: {} max id: {}",
                tx_id,
                tx_id + 1,
                index,
                self.transactions.len(),
                self.tx_id
            );
            self.tx_index_completed = 0;
            self.transactions.remove(index);
        }
    }

    /// Get transaction as per the given transaction ID. Transaction ID with
    /// which the lookup is supposed to be done as per the calls from AppLayer
    /// parser in C. This requires an internal transaction ID to be maintained.
    ///
    /// Arguments:
    /// * `tx_id`: internal transaction ID to track transactions
    ///
    /// Return value:
    /// Option mutable reference to DCERPCTransaction
    pub fn get_tx(&mut self, tx_id: u64) -> Option<&mut DCERPCTransaction> {
        for tx in &mut self.transactions {
            let found = tx.id == tx_id + 1;
            if found {
                return Some(tx);
            }
        }
        None
    }

    /// Find the transaction as per call ID defined in header. If the tx is not
    /// found, create one.
    ///
    /// Arguments:
    /// * `call_id`: call_id param derived from TCP Header
    /// * `dir`: direction of the flow
    ///
    /// Return value:
    /// Option mutable reference to DCERPCTransaction
    pub fn get_tx_by_call_id(
        &mut self, call_id: u32, dir: Direction, cmd: u8,
    ) -> Option<&mut DCERPCTransaction> {
        for tx in &mut self.transactions {
            let found = tx.call_id == call_id;
            if found {
                match dir {
                    Direction::ToServer => {
                        if tx.req_done || tx.req_lost {
                            continue;
                        }
                        /* do not match if the transaction's command does not match expected */
                        if tx.req_cmd != cmd && get_req_type_for_resp(tx.resp_cmd) != cmd {
                            continue;
                        }
                    }
                    Direction::ToClient => {
                        if tx.resp_done || tx.resp_lost {
                            continue;
                        }
                        /* do not match if the transaction's command does not match expected */
                        if tx.resp_cmd != cmd && !is_resp_type_for_req(tx.req_cmd, cmd) {
                            continue;
                        }
                    }
                }
                tx.tx_data.0.updated_tc = true;
                tx.tx_data.0.updated_ts = true;
                return Some(tx);
            }
        }
        None
    }

    fn post_gap_housekeeping(&mut self, dir: Direction) {
        SCLogDebug!(
            "ts ssn gap: {:?}, tc ssn gap: {:?}, dir: {:?}",
            self.ts_ssn_gap,
            self.tc_ssn_gap,
            dir
        );
        if self.ts_ssn_gap && dir == Direction::ToServer {
            for tx in &mut self.transactions {
                if tx.id > self.tx_id {
                    SCLogDebug!("post_gap_housekeeping: done");
                    break;
                }
                if !tx.req_done {
                    tx.req_lost = true;
                }
                tx.req_done = true;
                if let Some(flow) = self.flow {
                    sc_app_layer_parser_trigger_raw_stream_inspection(flow, dir as i32);
                }
            }
        } else if self.tc_ssn_gap && dir == Direction::ToClient {
            for tx in &mut self.transactions {
                if tx.id > self.tx_id {
                    SCLogDebug!("post_gap_housekeeping: done");
                    break;
                }
                if !tx.req_done {
                    tx.req_lost = true;
                }
                if !tx.resp_done {
                    tx.resp_lost = true;
                }
                tx.req_done = true;
                tx.resp_done = true;
                if let Some(flow) = self.flow {
                    sc_app_layer_parser_trigger_raw_stream_inspection(flow, dir as i32);
                }
            }
        }
    }

    pub fn search_dcerpc_record<'a>(&mut self, i: &'a [u8]) -> IResult<&'a [u8], &'a [u8]> {
        let mut d = i;
        while d.len() >= 2 {
            if d[0] == 0x05 && d[1] == 0x00 {
                return Ok((&d[2..], d));
            }
            d = &d[1..];
        }
        Err(Err::Incomplete(Needed::new(2_usize - d.len())))
    }

    pub fn handle_bindctxitem(
        &mut self, input: &[u8], uuid_internal_id: u16, hdr: &DCERPCHdr,
    ) -> i32 {
        let endianness = if hdr.packed_drep[0] & 0x10 == 0 {
            Endianness::Big
        } else {
            Endianness::Little
        };
        match parser::parse_bindctx_item(input, endianness) {
            Ok((leftover_bytes, ctxitem)) => {
                let mut uuidentry = DCERPCUuidEntry::new();
                uuidentry.uuid = ctxitem.uuid;
                uuidentry.internal_id = uuid_internal_id;
                uuidentry.call_id = hdr.call_id;
                uuidentry.ctxid = ctxitem.ctxid;
                uuidentry.version = ctxitem.version;
                uuidentry.versionminor = ctxitem.versionminor;
                let pfcflags = hdr.pfc_flags;
                // Store the first frag flag in the uuid as pfc_flags will
                // be overwritten by new packets
                if pfcflags & PFC_FIRST_FRAG > 0 {
                    uuidentry.flags |= DCERPC_UUID_ENTRY_FLAG_FF;
                }
                for uuid in self.interface_uuids.iter_mut() {
                    if uuid.ctxid == uuidentry.ctxid {
                        *uuid = uuidentry;
                        return (input.len() - leftover_bytes.len()) as i32;
                    }
                }
                // arbitrary bound
                if self.interface_uuids.len() < 64 {
                    self.interface_uuids.push(uuidentry);
                }
                (input.len() - leftover_bytes.len()) as i32
            }
            Err(Err::Incomplete(_)) => {
                // Insufficient data.
                SCLogDebug!("Insufficient data while parsing DCERPC BIND CTXItem");
                -1
            }
            Err(_) => {
                // Error, probably malformed data.
                SCLogDebug!("An error occurred while parsing DCERPC BIND CTXItem");
                -1
            }
        }
    }

    pub fn process_bind_pdu(&mut self, input: &[u8], hdr: &DCERPCHdr) -> i32 {
        let mut retval = 0;
        let mut idx = 12; // Bytes consumed if parser returns OK would be 12
        match parser::parse_dcerpc_bind(input) {
            Ok((leftover_bytes, header)) => {
                let numctxitems = header.numctxitems;
                for i in 0..numctxitems {
                    retval = self.handle_bindctxitem(&input[idx as usize..], i as u16, hdr);
                    if retval == -1 {
                        SCLogDebug!("Error handling BindCtxItem");
                        return -1;
                    }
                    idx += retval;
                }
                let mut tx = self.create_tx(hdr);
                tx.req_cmd = hdr.hdrtype;
                tx.req_seen = true;
                tx.req_done = true;
                if let Some(flow) = self.flow {
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToServer as i32,
                    );
                }
                tx.frag_cnt_ts = 1;
                self.transactions.push_back(tx);
                // Bytes parsed with `parse_dcerpc_bind` + (bytes parsed per bindctxitem [44] * number
                // of bindctxitems)
                (input.len() - leftover_bytes.len()) as i32 + retval * numctxitems as i32
            }
            Err(Err::Incomplete(_)) => {
                // Insufficient data.
                SCLogDebug!("Insufficient data while parsing DCERPC BIND header");
                -1
            }
            Err(_) => {
                // Error, probably malformed data.
                SCLogDebug!("An error occurred while parsing DCERPC BIND header");
                -1
            }
        }
    }

    pub fn process_bindack_pdu(&mut self, input: &[u8], call_id: u32) -> i32 {
        match parser::parse_dcerpc_bindack(input) {
            Ok((leftover_bytes, back)) => {
                for (uuid_internal_id, r) in back.ctxitems.iter().enumerate() {
                    for uuid in self.interface_uuids.iter_mut().rev() {
                        if uuid.internal_id == uuid_internal_id as u16 && uuid.call_id == call_id {
                            uuid.result = r.ack_result;
                            uuid.acked = true;
                            if uuid.result == 0 {
                                SCLogDebug!("DCERPC BINDACK accepted UUID: {:?}", uuid);
                            }
                        }
                    }
                }
                (input.len() - leftover_bytes.len()) as i32
            }
            Err(Err::Incomplete(_)) => {
                // Insufficient data.
                SCLogDebug!("Insufficient data while parsing DCERPC BINDACK");
                -1
            }
            Err(_) => {
                // Error, probably malformed data.
                SCLogDebug!("An error occurred while parsing DCERPC BINDACK");
                -1
            }
        }
    }

    pub fn handle_stub_data(
        &mut self, input: &[u8], input_len: usize, dir: Direction, hdr: &DCERPCHdr,
    ) -> u16 {
        let retval;
        let hdrpfcflags = hdr.pfc_flags;
        let padleft = self.padleft;
        let call_id = hdr.call_id;
        let hdrtype = hdr.hdrtype;
        let tx;
        if let Some(transaction) = self.get_tx_by_call_id(call_id, dir, hdrtype) {
            tx = transaction;
        } else {
            SCLogDebug!("No transaction found matching the call ID: {:?}", call_id);
            return 0;
        }

        // Update the stub params based on the packet type
        match hdrtype {
            DCERPC_TYPE_REQUEST => {
                retval = evaluate_stub_params(
                    input,
                    input_len,
                    hdrpfcflags,
                    padleft,
                    &mut tx.stub_data_buffer_ts,
                    &mut tx.stub_data_buffer_reset_ts,
                );
                tx.req_done = tx.stub_data_buffer_reset_ts;
                tx.frag_cnt_ts = tx.frag_cnt_ts.saturating_add(1);
                if let Some(flow) = self.flow {
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToServer as i32,
                    );
                }
            }
            DCERPC_TYPE_RESPONSE => {
                retval = evaluate_stub_params(
                    input,
                    input_len,
                    hdrpfcflags,
                    padleft,
                    &mut tx.stub_data_buffer_tc,
                    &mut tx.stub_data_buffer_reset_tc,
                );
                tx.resp_done = tx.stub_data_buffer_reset_tc;
                tx.frag_cnt_tc = tx.frag_cnt_tc.saturating_add(1);
                if let Some(flow) = self.flow {
                    sc_app_layer_parser_trigger_raw_stream_inspection(
                        flow,
                        Direction::ToClient as i32,
                    );
                }
            }
            _ => {
                SCLogDebug!("Unrecognized packet type");
                return 0;
            }
        }
        // Update the remaining fragment length
        self.padleft -= retval;

        retval
    }

    /// Handles stub data for both request and response.
    ///
    /// Arguments:
    /// * `input`: bytes left *after* parsing header.
    /// * `bytes_consumed`: bytes consumed *after* parsing header.
    /// * `dir`: direction whose stub is supposed to be handled.
    ///
    /// Return value:
    /// * Success: Number of bytes successfully parsed.
    /// * Failure: -1 in case fragment length defined by header mismatches the data.
    pub fn handle_common_stub(
        &mut self, input: &[u8], bytes_consumed: usize, dir: Direction, hdr: &DCERPCHdr,
    ) -> i32 {
        let fraglen = hdr.frag_length;
        if (fraglen as usize) < bytes_consumed + (DCERPC_HDR_LEN as usize) {
            return -1;
        }
        // Above check makes sure padleft stays in u16 limits
        self.padleft = fraglen - DCERPC_HDR_LEN - bytes_consumed as u16;
        let mut input_left = input.len() - bytes_consumed;
        let mut parsed = bytes_consumed as i32;
        while input_left > 0 && parsed < fraglen as i32 {
            let retval = self.handle_stub_data(&input[parsed as usize..], input_left, dir, hdr);
            if retval > 0 && retval as usize <= input_left {
                parsed += retval as i32;
                input_left -= <u16 as std::convert::Into<usize>>::into(retval);
            } else if input_left > 0 {
                SCLogDebug!(
                    "Error parsing DCERPC {} stub data",
                    if dir == Direction::ToServer {
                        "request"
                    } else {
                        "response"
                    }
                );
                parsed -= input_left as i32;
                input_left = 0;
            }
        }
        parsed
    }

    pub fn process_request_pdu(&mut self, input: &[u8], hdr: &DCERPCHdr) -> i32 {
        let endianness = if hdr.packed_drep[0] & 0x10 == 0 {
            Endianness::Big
        } else {
            Endianness::Little
        };
        match parser::parse_dcerpc_request(input, endianness) {
            Ok((leftover_input, request)) => {
                let call_id = hdr.call_id;
                let hdr_type = hdr.hdrtype;
                let mut transaction =
                    self.get_tx_by_call_id(call_id, Direction::ToServer, hdr_type);
                match transaction {
                    Some(ref mut tx) => {
                        tx.req_cmd = hdr_type;
                        tx.req_seen = true;
                        tx.ctxid = request.ctxid;
                        tx.opnum = request.opnum;
                        tx.first_request_seen = request.first_request_seen;
                    }
                    None => {
                        let mut tx = self.create_tx(hdr);
                        tx.req_cmd = hdr_type;
                        tx.req_seen = true;
                        tx.ctxid = request.ctxid;
                        tx.opnum = request.opnum;
                        tx.first_request_seen = request.first_request_seen;
                        self.transactions.push_back(tx);
                    }
                }
                let parsed = self.handle_common_stub(
                    input,
                    input.len() - leftover_input.len(),
                    Direction::ToServer,
                    hdr,
                );
                parsed
            }
            Err(Err::Incomplete(_)) => {
                // Insufficient data.
                SCLogDebug!("Insufficient data while parsing DCERPC REQUEST");
                -1
            }
            Err(_) => {
                // Error, probably malformed data.
                SCLogDebug!("An error occurred while parsing DCERPC REQUEST");
                -1
            }
        }
    }

    fn save_unhandled_ptypes(&mut self, hdr: &DCERPCHdr, direction: Direction) {
        /* Create tx even on unhandled PDU types to be able to
         * at least issue a match on header only fields */
        let mut tx = self.create_tx(hdr);
        if direction == Direction::ToServer {
            tx.req_cmd = hdr.hdrtype;
            tx.req_seen = true;
        } else {
            tx.resp_cmd = hdr.hdrtype;
            tx.resp_seen = true;
        }
        tx.req_done = true;
        tx.resp_done = true;
        self.transactions.push_back(tx);
        // recognized DCERPC PDU types that we do not process
        SCLogDebug!("Unhandled packet type: {:?}", hdr.hdrtype);
    }

    pub fn handle_input_data(
        &mut self, stream_slice: StreamSlice, direction: Direction,
    ) -> AppLayerResult {
        let mut cur_i = stream_slice.as_slice();
        let mut consumed = 0u32;

        // Skip the record since this means that its in the middle of a known length record
        if (self.ts_gap && direction == Direction::ToServer)
            || (self.tc_gap && direction == Direction::ToClient)
        {
            SCLogDebug!("Trying to catch up after GAP (input {})", cur_i.len());
            match self.search_dcerpc_record(cur_i) {
                Ok((_, pg)) => {
                    SCLogDebug!("DCERPC record found");
                    let offset = cur_i.len() - pg.len();
                    cur_i = &cur_i[offset..];
                    consumed = offset as u32;
                    match direction {
                        Direction::ToServer => {
                            self.ts_gap = false;
                        }
                        Direction::ToClient => {
                            self.tc_gap = false;
                        }
                    }
                }
                _ => {
                    consumed = cur_i.len() as u32;
                    // At least 2 bytes are required to know if a new record is beginning
                    if consumed < 2 {
                        consumed = 0;
                    } else {
                        consumed -= 1;
                    }
                    SCLogDebug!("DCERPC record NOT found");
                    return AppLayerResult::incomplete(consumed, 2);
                }
            }
        }

        let mut flow = std::ptr::null_mut();
        if let Some(f) = self.flow {
            flow = f;
        }
        // Check if header data was complete. In case of EoF or incomplete data, wait for more
        // data else return error

        while !cur_i.is_empty() {
            let hdr = match parser::parse_dcerpc_header(cur_i) {
                Ok((_leftover_bytes, header)) => {
                    if header.rpc_vers != 5
                        || (header.rpc_vers_minor != 0 && header.rpc_vers_minor != 1)
                    {
                        SCLogDebug!(
                        "DCERPC Header did not validate. Major version: {:?} Minor version: {:?}",
                        header.rpc_vers,
                        header.rpc_vers_minor
                    );
                        return AppLayerResult::err();
                    }
                    header
                }
                Err(Err::Incomplete(_)) => {
                    // Insufficient data.
                    SCLogDebug!("Insufficient data while parsing DCERPC header");
                    return AppLayerResult::incomplete(consumed, DCERPC_HDR_LEN as u32);
                }
                Err(Err::Error(Error {
                    code: ErrorKind::Eof,
                    ..
                })) => {
                    SCLogDebug!("EoF reached while parsing DCERPC header");
                    return AppLayerResult::incomplete(consumed, DCERPC_HDR_LEN as u32);
                }
                Err(_) => {
                    // Error, probably malformed data.
                    SCLogDebug!("An error occurred while parsing DCERPC header");
                    return AppLayerResult::err();
                }
            };
            let parsed = DCERPC_HDR_LEN;
            let fraglen = hdr.frag_length;
            match fraglen.cmp(&parsed) {
                cmp::Ordering::Less => {
                    // fragment length should at least be header length
                    SCLogDebug!("Erroneous fragment length");
                    return AppLayerResult::err();
                }
                cmp::Ordering::Equal => {
                    // input only consists of the header and that was consumed, so, return early
                    cur_i = &cur_i[fraglen as usize..];
                    consumed += fraglen as u32;
                    // save header-only PDU types too
                    if matches!(
                        hdr.hdrtype,
                        DCERPC_TYPE_SHUTDOWN | DCERPC_TYPE_CO_CANCEL | DCERPC_TYPE_ORPHANED
                    ) {
                        self.save_unhandled_ptypes(&hdr, direction);
                        /* DCERPC_TYPE_CO_CANCEL and ORPHANED can optionally be more than header
                         * too so they're also handled later on the in the unrecognized branch */
                    }
                    continue;
                }
                cmp::Ordering::Greater => {}
            }

            if cur_i.len() < fraglen as usize {
                SCLogDebug!("Possibly fragmented data, waiting for more..");
                return AppLayerResult::incomplete(consumed, fraglen.into());
            }

            let hdrtype = hdr.hdrtype;

            let _hdr = Frame::new(
                flow,
                &stream_slice,
                cur_i,
                parsed as i64,
                DCERPCFrameType::Hdr as u8,
                None,
            );
            let _pdu = Frame::new(
                flow,
                &stream_slice,
                cur_i,
                fraglen as i64,
                DCERPCFrameType::Pdu as u8,
                None,
            );
            if fraglen >= DCERPC_HDR_LEN && cur_i.len() > DCERPC_HDR_LEN as usize {
                let _data = Frame::new(
                    flow,
                    &stream_slice,
                    &cur_i[DCERPC_HDR_LEN as usize..],
                    (fraglen - DCERPC_HDR_LEN) as i64,
                    DCERPCFrameType::Data as u8,
                    None,
                );
            }
            let current_call_id = hdr.call_id;

            debug_validate_bug_on!(parsed > fraglen);
            match hdrtype {
                DCERPC_TYPE_BIND | DCERPC_TYPE_ALTER_CONTEXT => {
                    let retval =
                        self.process_bind_pdu(&cur_i[parsed as usize..fraglen as usize], &hdr);
                    if retval == -1 {
                        return AppLayerResult::err();
                    }
                }
                DCERPC_TYPE_BINDACK | DCERPC_TYPE_ALTER_CONTEXT_RESP => {
                    let retval = self.process_bindack_pdu(
                        &cur_i[parsed as usize..fraglen as usize],
                        hdr.call_id,
                    );
                    if retval == -1 {
                        return AppLayerResult::err();
                    }
                    let tx = if let Some(tx) =
                        self.get_tx_by_call_id(current_call_id, Direction::ToClient, hdrtype)
                    {
                        tx.resp_cmd = hdrtype;
                        tx.resp_seen = true;
                        tx
                    } else {
                        let mut tx = self.create_tx(&hdr);
                        tx.resp_cmd = hdrtype;
                        tx.resp_seen = true;
                        self.transactions.push_back(tx);
                        self.transactions.back_mut().unwrap()
                    };
                    tx.resp_done = true;
                    tx.frag_cnt_tc = 1;
                    if let Some(flow) = self.flow {
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                    }
                }
                DCERPC_TYPE_REQUEST => {
                    let retval =
                        self.process_request_pdu(&cur_i[parsed as usize..fraglen as usize], &hdr);
                    if retval < 0 {
                        return AppLayerResult::err();
                    }
                    // In case the response came first, the transaction would complete later when
                    // the corresponding request also comes through
                }
                DCERPC_TYPE_RESPONSE => {
                    let transaction =
                        self.get_tx_by_call_id(current_call_id, Direction::ToClient, hdrtype);
                    match transaction {
                        Some(tx) => {
                            tx.resp_cmd = hdrtype;
                            tx.resp_seen = true;
                        }
                        None => {
                            let mut tx = self.create_tx(&hdr);
                            tx.resp_cmd = hdrtype;
                            tx.resp_seen = true;
                            self.transactions.push_back(tx);
                        }
                    };
                    let retval = self.handle_common_stub(
                        &cur_i[parsed as usize..fraglen as usize],
                        0,
                        Direction::ToClient,
                        &hdr,
                    );
                    if retval < 0 {
                        return AppLayerResult::err();
                    }
                }
                DCERPC_TYPE_FAULT | DCERPC_TYPE_BINDNAK => {
                    let tx = if let Some(tx) =
                        self.get_tx_by_call_id(current_call_id, Direction::ToClient, hdrtype)
                    {
                        tx
                    } else {
                        let mut tx = self.create_tx(&hdr);
                        /* a request matching a failure reply can't be paired later
                         * so close the request side too */
                        tx.req_done = true;
                        self.transactions.push_back(tx);
                        self.transactions.back_mut().unwrap()
                    };
                    tx.resp_cmd = hdrtype;
                    tx.resp_seen = true;
                    tx.resp_done = true;
                    if let Some(flow) = self.flow {
                        sc_app_layer_parser_trigger_raw_stream_inspection(
                            flow,
                            Direction::ToClient as i32,
                        );
                    }
                }
                DCERPC_TYPE_PING
                | DCERPC_TYPE_WORKING
                | DCERPC_TYPE_NOCALL
                | DCERPC_TYPE_REJECT
                | DCERPC_TYPE_ACK
                | DCERPC_TYPE_CL_CANCEL
                | DCERPC_TYPE_FACK
                | DCERPC_TYPE_CANCEL_ACK
                | DCERPC_TYPE_AUTH3
                | DCERPC_TYPE_CO_CANCEL
                | DCERPC_TYPE_ORPHANED
                | DCERPC_TYPE_RTS => {
                    self.save_unhandled_ptypes(&hdr, direction);
                }
                _ => {
                    SCLogDebug!("Unrecognized packet type: {:?}", hdrtype);
                }
            }
            consumed += fraglen as u32;
            cur_i = &cur_i[fraglen as usize..];
        }

        self.post_gap_housekeeping(direction);
        return AppLayerResult::ok();
    }
}

fn evaluate_stub_params(
    input: &[u8], input_len: usize, hdrflags: u8, lenleft: u16, stub_data_buffer: &mut Vec<u8>,
    stub_data_buffer_reset: &mut bool,
) -> u16 {
    let fragtype = hdrflags & (PFC_FIRST_FRAG | PFC_LAST_FRAG);
    // min of usize and u16 is a valid u16
    let stub_len: u16 = cmp::min(lenleft as usize, input_len) as u16;
    if stub_len == 0 {
        return 0;
    }
    if stub_len == lenleft && (fragtype & PFC_LAST_FRAG > 0) {
        *stub_data_buffer_reset = true;
    }

    let input_slice = &input[..stub_len as usize];
    let max_size = cfg_max_stub_size() as usize;
    if (stub_data_buffer.len() + input_slice.len()) < max_size {
        stub_data_buffer.extend_from_slice(input_slice);
    } else if stub_data_buffer.len() < max_size {
        stub_data_buffer.extend_from_slice(&input_slice[..max_size - stub_data_buffer.len()]);
    }

    stub_len
}

unsafe extern "C" fn parse_request(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, DCERPCState);
    let flags = stream_slice.flags();

    SCLogDebug!(
        "Handling request: input_len {} flags {:x} EOF {}",
        stream_slice.len(),
        flags,
        flags & core::STREAM_EOF != 0
    );
    if flags & core::STREAM_EOF != 0 && stream_slice.is_empty() {
        return AppLayerResult::ok();
    }
    /* START with MIDSTREAM set: record might be starting the middle. */
    if flags & (core::STREAM_START | core::STREAM_MIDSTREAM)
        == (core::STREAM_START | core::STREAM_MIDSTREAM)
    {
        state.ts_gap = true;
    }
    if !stream_slice.is_gap() {
        state.flow = Some(flow);
        return state.handle_input_data(stream_slice, Direction::ToServer);
    }
    AppLayerResult::err()
}

unsafe extern "C" fn parse_response(
    flow: *mut Flow, state: *mut std::os::raw::c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut std::os::raw::c_void,
) -> AppLayerResult {
    let state = cast_pointer!(state, DCERPCState);
    let flags = stream_slice.flags();

    if flags & core::STREAM_EOF != 0 && stream_slice.is_empty() {
        return AppLayerResult::ok();
    }
    /* START with MIDSTREAM set: record might be starting the middle. */
    if flags & (core::STREAM_START | core::STREAM_MIDSTREAM)
        == (core::STREAM_START | core::STREAM_MIDSTREAM)
    {
        state.tc_gap = true;
    }
    if !stream_slice.is_gap() {
        state.flow = Some(flow);
        return state.handle_input_data(stream_slice, Direction::ToClient);
    }
    AppLayerResult::err()
}

extern "C" fn state_new(
    _orig_state: *mut std::os::raw::c_void, _orig_proto: AppProto,
) -> *mut std::os::raw::c_void {
    let state = DCERPCState::new();
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut _;
}

extern "C" fn state_free(state: *mut std::os::raw::c_void) {
    std::mem::drop(unsafe { Box::from_raw(state as *mut DCERPCState) });
}

unsafe extern "C" fn state_transaction_free(state: *mut std::os::raw::c_void, tx_id: u64) {
    let dce_state = cast_pointer!(state, DCERPCState);
    SCLogDebug!("freeing tx {}", tx_id);
    dce_state.free_tx(tx_id);
}

unsafe extern "C" fn get_tx(
    vtx: *mut std::os::raw::c_void, tx_id: u64,
) -> *mut std::os::raw::c_void {
    let dce_state = cast_pointer!(vtx, DCERPCState);
    match dce_state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn get_tx_cnt(vtx: *mut std::os::raw::c_void) -> u64 {
    let dce_state = cast_pointer!(vtx, DCERPCState);
    dce_state.tx_id
}

pub(super) unsafe extern "C" fn get_alstate_progress(
    tx: *mut std::os::raw::c_void, direction: u8,
) -> std::os::raw::c_int {
    let tx = cast_pointer!(tx, DCERPCTransaction);
    if direction == u8::from(Direction::ToServer) && tx.req_done {
        SCLogDebug!("tx {} TOSERVER progress 1 => {:?}", tx.call_id, tx);
        return 1;
    } else if direction == u8::from(Direction::ToClient) && tx.resp_done {
        SCLogDebug!("tx {} TOCLIENT progress 1 => {:?}", tx.call_id, tx);
        return 1;
    }
    SCLogDebug!("tx {} direction {} progress 0", tx.call_id, direction);
    return 0;
}

unsafe extern "C" fn get_tx_data(
    tx: *mut std::os::raw::c_void,
) -> *mut suricata_sys::sys::AppLayerTxData {
    let tx = cast_pointer!(tx, DCERPCTransaction);
    return &mut tx.tx_data.0;
}

unsafe extern "C" fn probe_tcp(
    _f: *const Flow, direction: u8, input: *const u8, len: u32, rdir: *mut u8,
) -> AppProto {
    SCLogDebug!("Probing packet for DCERPC");
    if len == 0 || input.is_null() {
        return core::ALPROTO_UNKNOWN;
    }
    let slice: &[u8] = std::slice::from_raw_parts(input as *mut u8, len as usize);
    //is_incomplete is checked by caller
    let (is_dcerpc, is_request) = parser::probe(slice);
    if is_dcerpc {
        let dir = if is_request {
            Direction::ToServer
        } else {
            Direction::ToClient
        };
        if (direction & DIR_BOTH) != dir as u8 {
            *rdir = dir as u8;
        }
        return ALPROTO_DCERPC;
    }
    return core::ALPROTO_FAILED;
}

fn register_pattern_probe() -> i8 {
    unsafe {
        if SCAppLayerProtoDetectPMRegisterPatternCSwPP(
            IPPROTO_TCP,
            ALPROTO_DCERPC,
            b"|05 00|\0".as_ptr() as *const std::os::raw::c_char,
            2,
            0,
            Direction::ToServer.into(),
            Some(probe_tcp),
            DCERPC_HDR_LEN,
            DCERPC_HDR_LEN,
        ) < 0
        {
            SCLogDebug!("TOSERVER => SCAppLayerProtoDetectPMRegisterPatternCSwPP FAILED");
            return -1;
        }
        if SCAppLayerProtoDetectPMRegisterPatternCSwPP(
            IPPROTO_TCP,
            ALPROTO_DCERPC,
            b"|05 00|\0".as_ptr() as *const std::os::raw::c_char,
            2,
            0,
            Direction::ToClient.into(),
            Some(probe_tcp),
            DCERPC_HDR_LEN,
            DCERPC_HDR_LEN,
        ) < 0
        {
            SCLogDebug!("TOCLIENT => SCAppLayerProtoDetectPMRegisterPatternCSwPP FAILED");
            return -1;
        }
    }

    0
}

export_state_data_get!(get_state_data, DCERPCState);

// Parser name as a C style string.
pub const PARSER_NAME: &[u8] = b"dcerpc\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterDcerpcParser() {
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const std::os::raw::c_char,
        default_port: std::ptr::null(),
        ipproto: IPPROTO_TCP,
        probe_ts: None,
        probe_tc: None,
        min_depth: 0,
        max_depth: 16,
        state_new,
        state_free,
        tx_free: state_transaction_free,
        parse_ts: parse_request,
        parse_tc: parse_response,
        get_tx_count: get_tx_cnt,
        get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: get_alstate_progress,
        get_eventinfo: None,
        get_eventinfo_byid: None,
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(applayer::state_get_tx_iterator::<DCERPCState, DCERPCTransaction>),
        get_tx_data,
        get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: Some(DCERPCFrameType::ffi_id_from_name),
        get_frame_name_by_id: Some(DCERPCFrameType::ffi_name_from_id),
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_DCERPC = alproto;
        if register_pattern_probe() < 0 {
            return;
        }
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.dcerpc.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                DCERPC_MAX_TX = v;
            } else {
                SCLogError!("Invalid value for smb.max-tx");
            }
        }
        SCLogDebug!("Rust DCERPC parser registered.");
        let retval = conf_get("app-layer.protocols.dcerpc.max-stub-size");
        if let Some(val) = retval {
            match get_memval(val) {
                Ok(retval) => {
                    if retval > 0 {
                        DCERPC_MAX_STUB_SIZE = retval as u32;
                    } else {
                        SCLogError!("Invalid max-stub-size value");
                    }
                }
                Err(_) => {
                    SCLogError!("Invalid max-stub-size value");
                }
            }
        }
    } else {
        SCLogDebug!("Protocol detector and parser disabled for DCERPC.");
    }
}

#[cfg(test)]
mod tests {
    use super::parser;
    use crate::applayer::{AppLayerResult, AppLayerResultRust, StreamSlice, StreamSliceRust};
    use crate::core::*;
    use crate::dcerpc::dcerpc::DCERPCState;
    use crate::direction::Direction;
    use std::cmp;

    #[test]
    fn test_process_bind_pdu() {
        let header = crate::dcerpc::samples::REQUEST_HEADER;
        let bind = crate::dcerpc::samples::BIND_BODY;
        let mut dcerpc_state = DCERPCState::new();
        let hdr = parser::parse_dcerpc_header(header).unwrap().1;
        assert_eq!(1068, dcerpc_state.process_bind_pdu(bind, &hdr));
    }

    #[test]
    fn test_handle_bindctxitem() {
        let header = crate::dcerpc::samples::REQUEST_HEADER;
        let bind = crate::dcerpc::samples::BIND_ITEM;
        let mut dcerpc_state = DCERPCState::new();
        let hdr = parser::parse_dcerpc_header(header).unwrap().1;
        assert_eq!(44, dcerpc_state.handle_bindctxitem(bind, 0, &hdr));
    }

    #[test]
    fn test_process_bindack_pdu() {
        let bind = crate::dcerpc::samples::BIND;
        let bindack = crate::dcerpc::samples::BINDACK_BODY;
        let mut dcerpc_state = DCERPCState::new();
        let hdr = parser::parse_dcerpc_header(bind).unwrap().1;
        assert_eq!(1068, dcerpc_state.process_bind_pdu(&bind[16..], &hdr));
        assert_eq!(604, dcerpc_state.process_bindack_pdu(bindack, hdr.call_id));
        assert_eq!(24, dcerpc_state.interface_uuids.len());
        for i in 0..24 {
            assert!(dcerpc_state.interface_uuids[i].acked);
            if i == 11 {
                assert_eq!(
                    vec!(57, 25, 40, 106, 177, 12, 17, 208, 155, 168, 0, 192, 79, 217, 46, 245),
                    dcerpc_state.interface_uuids[11].uuid
                );
                assert_eq!(11, dcerpc_state.interface_uuids[11].internal_id);
                assert_eq!(0, dcerpc_state.interface_uuids[11].result);
            } else {
                assert_ne!(0, dcerpc_state.interface_uuids[i].result);
            }
        }
    }

    #[test]
    pub fn test_process_request_pdu() {
        let request = crate::dcerpc::samples::REQUEST_FRAGMENT;
        let mut dcerpc_state = DCERPCState::new();
        let hdr = parser::parse_dcerpc_header(request).unwrap().1;
        assert_eq!(1008, dcerpc_state.process_request_pdu(&request[16..], &hdr));
    }

    #[test]
    pub fn test_parse_dcerpc() {
        let request = crate::dcerpc::samples::REQUEST;
        let mut dcerpc_state = DCERPCState::new();
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(request, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        let tx = &dcerpc_state.transactions[0];
        assert_eq!(11, tx.ctxid);
        assert_eq!(9, tx.opnum);
        assert_eq!(1, tx.first_request_seen);
        assert_eq!(1000, tx.stub_data_buffer_ts.len());
        assert!(tx.stub_data_buffer_reset_ts);
    }

    #[test]
    pub fn test_parse_bind_pdu() {
        let bind1 = crate::dcerpc::samples::BIND_START;
        let bind2 = crate::dcerpc::samples::BIND_END;
        let mut dcerpc_state = DCERPCState::new();
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind1, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(
            AppLayerResult::ok(), // TODO ASK if this is correct?
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind2, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
    }

    #[test]
    // Check if the parser accepts bind pdus that have context ids starting
    // from a non-zero value.
    pub fn test_parse_bind_pdu_ctx_id_non_zero() {
        let bindbuf = crate::dcerpc::samples::NONZERO;
        let mut dcerpc_state = DCERPCState::new();
        let expected_uuid = crate::dcerpc::samples::NONZERO_UUID;
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bindbuf, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(1, dcerpc_state.interface_uuids.len());
        let bind_uuid = &dcerpc_state.interface_uuids[0].uuid;
        assert_eq!(
            cmp::Ordering::Equal,
            bind_uuid
                .iter()
                .zip(expected_uuid)
                .map(|(x, y)| x.cmp(y))
                .find(|&ord| ord != cmp::Ordering::Equal)
                .unwrap_or_else(|| bind_uuid.len().cmp(&expected_uuid.len()))
        );
    }

    #[test]
    // Check for correct internal ids for bind_acks
    pub fn test_parse_bindack_internal_ids() {
        let bind1 = crate::dcerpc::samples::MULTI1;
        let bind_ack1 = crate::dcerpc::samples::ACK1;
        let bind2 = crate::dcerpc::samples::MULTI2;
        let bind_ack2 = crate::dcerpc::samples::ACK2;
        let bind3 = crate::dcerpc::samples::MULTI3;
        let bind_ack3 = crate::dcerpc::samples::ACK3;
        let mut dcerpc_state = DCERPCState::new();
        let expected_uuid1 = vec![
            0x4b, 0x32, 0x4f, 0xc8, 0x16, 0x70, 0x01, 0xd3, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e,
            0xe1, 0x88,
        ];
        let expected_uuid2 = vec![
            0x4b, 0x32, 0x4f, 0xc8, 0x16, 0x70, 0x01, 0xd3, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e,
            0xe1, 0x88,
        ];
        let expected_uuid3 = vec![
            0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0xab, 0xcd, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab,
        ];
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind1, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind_ack1, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(13, dcerpc_state.interface_uuids.len());
        assert_eq!(12, dcerpc_state.interface_uuids[12].ctxid);
        assert_eq!(expected_uuid1, dcerpc_state.interface_uuids[12].uuid);
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind2, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind_ack2, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(16, dcerpc_state.interface_uuids.len());
        assert_eq!(15, dcerpc_state.interface_uuids[15].ctxid);
        assert_eq!(expected_uuid2, dcerpc_state.interface_uuids[15].uuid);
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind3, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind_ack3, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(16, dcerpc_state.interface_uuids.len());
        assert_eq!(11, dcerpc_state.interface_uuids[11].ctxid);
        assert_eq!(expected_uuid3, dcerpc_state.interface_uuids[11].uuid);
    }

    #[test]
    pub fn test_bind_acks_alter_contexts_internal_ids() {
        let bind = crate::dcerpc::samples::ALTER_BIND;
        let bindack = crate::dcerpc::samples::ALTER_ACK;
        let alter_context = crate::dcerpc::samples::ALTER;
        let alter_context_resp = crate::dcerpc::samples::ALTER_RESP;

        let mut dcerpc_state = DCERPCState::new();
        let expected_uuid1 = vec![
            0x34, 0x2c, 0xfd, 0x40, 0x3c, 0x6c, 0x11, 0xce, 0xa8, 0x93, 0x08, 0x00, 0x2b, 0x2e,
            0x9c, 0x6d,
        ];
        let expected_uuid2 = vec![
            0x57, 0x67, 0x4c, 0xd0, 0x52, 0x00, 0x11, 0xce, 0xa8, 0x97, 0x08, 0x00, 0x2b, 0x2e,
            0x9c, 0x6d,
        ];
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bind, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(bindack, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(1, dcerpc_state.interface_uuids.len());
        assert_eq!(0, dcerpc_state.interface_uuids[0].ctxid);
        assert_eq!(expected_uuid1, dcerpc_state.interface_uuids[0].uuid);
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(alter_context, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(
            AppLayerResult::ok(),
            dcerpc_state.handle_input_data(
                StreamSlice::from_slice(alter_context_resp, STREAM_TOSERVER, 0),
                Direction::ToServer
            )
        );
        assert_eq!(2, dcerpc_state.interface_uuids.len());
        assert_eq!(1, dcerpc_state.interface_uuids[1].ctxid);
        assert_eq!(expected_uuid2, dcerpc_state.interface_uuids[1].uuid);
    }
}

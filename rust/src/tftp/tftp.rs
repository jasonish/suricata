/* Copyright (C) 2017-2025 Open Information Security Foundation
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

// written by Clément Galland <clement.galland@epita.fr>

use std;
use suricata_ffi::direction::Direction;

use crate::applayer::{AppLayerStateData, AppLayerTxData};

#[derive(Debug, PartialEq, Eq)]
pub struct TFTPTransaction {
    pub opcode: u8,
    pub filename: String,
    pub mode: String,
    id: u64,
    tx_data: AppLayerTxData,
}

pub struct TFTPState {
    state_data: AppLayerStateData,
    pub transactions: Vec<TFTPTransaction>,
    /// tx counter for assigning incrementing id's to tx's
    tx_id: u64,
}

impl TFTPState {
    fn get_tx_by_id(&mut self, tx_id: u64) -> Option<&TFTPTransaction> {
        self.transactions.iter().find(|&tx| tx.id == tx_id + 1)
    }

    fn free_tx(&mut self, tx_id: u64) {
        let tx = self.transactions.iter().position(|tx| tx.id == tx_id + 1);
        debug_assert!(tx.is_some());
        if let Some(idx) = tx {
            let _ = self.transactions.remove(idx);
        }
    }
}

impl TFTPTransaction {
    pub fn new(opcode: u8, filename: String, mode: String, dir: Direction) -> TFTPTransaction {
        TFTPTransaction {
            opcode,
            filename,
            mode: mode.to_lowercase(),
            id: 0,
            tx_data: AppLayerTxData::for_direction(dir),
        }
    }
}

#[no_mangle]
pub extern "C" fn SCTftpStateAlloc() -> *mut std::os::raw::c_void {
    let state = TFTPState {
        state_data: AppLayerStateData::default(),
        transactions: Vec::new(),
        tx_id: 0,
    };
    let boxed = Box::new(state);
    return Box::into_raw(boxed) as *mut _;
}

#[no_mangle]
pub extern "C" fn SCTftpStateFree(state: *mut std::os::raw::c_void) {
    std::mem::drop(unsafe { Box::from_raw(state as *mut TFTPState) });
}

#[no_mangle]
pub extern "C" fn SCTftpStateTxFree(state: &mut TFTPState, tx_id: u64) {
    state.free_tx(tx_id);
}

#[no_mangle]
pub extern "C" fn SCTftpGetTx(state: &mut TFTPState, tx_id: u64) -> *mut std::os::raw::c_void {
    match state.get_tx_by_id(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn SCTftpGetTxCnt(state: &mut TFTPState) -> u64 {
    return state.tx_id;
}

fn parse_tftp_request(input: &[u8]) -> Option<TFTPTransaction> {
    let tx = super::parser::parse_tftp_request(input)?;
    Some(TFTPTransaction::new(tx.opcode, tx.filename, tx.mode, Direction::ToServer))
}

#[no_mangle]
pub unsafe extern "C" fn SCTftpParseRequest(
    state: &mut TFTPState, input: *const u8, len: u32,
) -> i64 {
    let buf = std::slice::from_raw_parts(input, len as usize);
    match parse_tftp_request(buf) {
        Some(mut tx) => {
            state.tx_id += 1;
            tx.id = state.tx_id;
            state.transactions.push(tx);
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn SCTftpGetTxData(
    tx: *mut std::os::raw::c_void,
) -> *mut suricata_sys::sys::AppLayerTxData {
    let tx = cast_pointer!(tx, TFTPTransaction);
    return &mut tx.tx_data.0;
}

#[no_mangle]
pub unsafe extern "C" fn SCTftpGetStateData(
    state: *mut std::os::raw::c_void,
) -> *mut AppLayerStateData {
    let state = cast_pointer!(state, TFTPState);
    return &mut state.state_data;
}

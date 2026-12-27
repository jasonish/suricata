/* Copyright (C) 2025 Open Information Security Foundation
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

use crate::jsonbuilder::{JsonBuilder, JsonError};

use super::INDICATORS;
use super::parser::{ApplicationHeader, Dnp3Transaction, LinkHeader, DNP3_APP_FC_UNSOLICITED_RESP};
use super::object::Object;
use super::reader::prefix_is_size;

fn log_iin(js: &mut JsonBuilder, iin: u16) -> Result<(), JsonError> {
    js.open_array("indicators")?;

    for (i, name) in INDICATORS.iter().enumerate() {
        if (iin & (1 << i)) != 0 {
            js.append_string(name)?;
        }
    }
    js.close()?;
    Ok(())
}

fn log_link_control(js: &mut JsonBuilder, lh: &LinkHeader) -> Result<(), JsonError> {
    js.set_bool("dir", lh.dir())?;
    js.set_bool("pri", lh.pri())?;
    js.set_bool("fcb", lh.fcb())?;
    js.set_bool("fcv", lh.fcv())?;
    js.set_uint("function_code", lh.fc())?;
    Ok(())
}

fn log_application_control(js: &mut JsonBuilder, ah: &ApplicationHeader) -> Result<(), JsonError> {
    js.set_bool("fir", ah.fir())?;
    js.set_bool("fin", ah.fin())?;
    js.set_bool("con", ah.con())?;
    js.set_bool("uns", ah.uns())?;
    js.set_uint("sequence", ah.seq())?;
    Ok(())
}

fn log_objects(js: &mut JsonBuilder, objects: &[Object]) -> Result<(), JsonError> {
    for object in objects {
        js.start_object()?;
        js.set_uint("group", object.group)?;
        js.set_uint("variation", object.variation)?;
        js.set_uint("qualifier", object.qualifier)?;
        js.set_uint("prefix_code", object.prefix_code)?;
        js.set_uint("range_code", object.range_code)?;
        js.set_uint("start", object.start)?;
        js.set_uint("stop", object.stop)?;
        js.set_uint("count", object.count)?;
        if !object.points.is_empty() {
            js.open_array("points")?;
            for point in &object.points {
                js.start_object()?;
                js.set_uint("prefix", point.prefix)?;
                js.set_uint("index", point.index)?;
                if prefix_is_size(object.prefix_code) {
                    js.set_uint("size", point.size)?;
                }
                point.log(js)?;
                js.close()?;
            }
            js.close()?;
        }
        js.close()?;
    }
    Ok(())
}

/// Log the body of a request or response: the fields of the "request"
/// or "response" object of the EVE dnp3 record.
fn log_tx_body(js: &mut JsonBuilder, tx: &Dnp3Transaction) -> Result<(), JsonError> {
    if tx.is_request {
        js.set_string("type", "request")?;
    } else if tx.ah.function_code == DNP3_APP_FC_UNSOLICITED_RESP {
        js.set_string("type", "unsolicited_response")?;
    } else {
        js.set_string("type", "response")?;
    }
    js.open_object("control")?;
    log_link_control(js, &tx.lh)?;
    js.close()?;
    js.set_uint("src", tx.lh.src)?;
    js.set_uint("dst", tx.lh.dst)?;
    js.open_object("application")?;
    js.open_object("control")?;
    log_application_control(js, &tx.ah)?;
    js.close()?;
    js.set_uint("function_code", tx.ah.function_code)?;
    if !tx.objects.is_empty() {
        js.open_array("objects")?;
        log_objects(js, &tx.objects)?;
        js.close()?;
    }
    js.set_bool("complete", tx.complete)?;
    js.close()?;
    if !tx.is_request {
        // As in C, the object is always present but empty when no
        // indicator is set.
        js.open_object("iin")?;
        let iin = u16::from(tx.iin.iin1) << 8 | u16::from(tx.iin.iin2);
        if iin != 0 {
            log_iin(js, iin)?;
        }
        js.close()?;
    }
    Ok(())
}

/// Is this transaction logged at all: event carrier transactions and
/// incomplete transactions are not.
fn tx_is_loggable(tx: &Dnp3Transaction) -> bool {
    // Carrier TX for app-layer events have no data.
    if tx.done && tx.buffer.is_empty() {
        return false;
    }
    tx.done
}

/// Log the EVE "dnp3" record for a transaction: {"dnp3": {...}}.
/// Returns false if the transaction is not loggable.
pub fn event(tx: &Dnp3Transaction, js: &mut JsonBuilder) -> bool {
    if !tx_is_loggable(tx) {
        return false;
    }
    let log = |js: &mut JsonBuilder| -> Result<(), JsonError> {
        js.open_object("dnp3")?;
        log_tx_body(js, tx)?;
        js.close()?;
        Ok(())
    };
    log(js).is_ok()
}

/// Log the alert metadata for a transaction:
/// {"dnp3": {"request": {...}}} or {"dnp3": {"response": {...}}}.
/// Returns false if nothing was logged. As in the C implementation, a
/// transaction that is not done still gets an empty "dnp3" object,
/// while an event carrier transaction gets nothing.
pub fn alert(tx: &Dnp3Transaction, js: &mut JsonBuilder) -> bool {
    if tx.done && tx.buffer.is_empty() {
        // Carrier TX for app-layer event, don't log.
        return false;
    }
    let mut logged = false;
    let mut log = |js: &mut JsonBuilder| -> Result<(), JsonError> {
        js.open_object("dnp3")?;
        if tx.done {
            js.open_object(if tx.is_request { "request" } else { "response" })?;
            log_tx_body(js, tx)?;
            js.close()?;
            logged = true;
        }
        js.close()?;
        Ok(())
    };
    log(js).is_ok() && logged
}

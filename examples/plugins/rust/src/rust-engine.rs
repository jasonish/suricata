//! Example EVE enrichment with per-worker and per-flow state. GPL-2.0-only.
use serde_json::{json, Value};
use suricata_plugin::storage::Storage;
use std::ffi::{c_int, c_void};
use suricata_plugin::api::{self, Observation};

#[derive(Default)]
struct State {
    storage: Storage<Flow, (), (), Counters>,
}

#[derive(Default)]
struct Counters {
    started: u64,
    finished: u64,
}

struct Flow {
    last: Observation,
    packets: u64,
    frame_len: usize,
}

impl State {
    fn observe(&mut self, event: Observation, len: usize) {
        match event.kind {
            api::FLOW_START => self.storage.worker.started += 1,
            api::FLOW_END => self.storage.worker.finished += 1,
            _ => {}
        }
        self.storage.on_flow(&event, || Flow { last: event, packets: 0, frame_len: 0 }, |flow| {
            if event.kind == api::FLOW_UPDATE {
                flow.last = event;
                flow.packets += 1;
                flow.frame_len = len;
            }
        });
    }

    fn extra(&self, id: u64) -> Value {
        let flow = self.storage.flows.get(&id);
        let mut fields = json!({"example":"eve-callback", "has_flow":flow.is_some()});
        if let Some(flow) = flow {
            let last = &flow.last;
            fields["flow_packets"] = json!(flow.packets);
            fields["packet_accessors"] = json!({
                "ip_proto": last.ip_proto, "to_server": last.direction == 1,
                "to_client": last.direction == 2, "ip_version": last.ip_version,
                "frame_len": flow.frame_len, "timestamp": last.timestamp_us,
            });
            if let Some(view) = last.flow() {
                fields["flow_accessors"] = json!({
                    "src_ip": view.source.ip(), "src_port": view.source.port(),
                    "dest_ip": view.destination.ip(), "dest_port": view.destination.port(),
                    "app_proto": view.app_proto,
                    "toserver_pkts": view.packets[0], "toclient_pkts": view.packets[1],
                });
            }
        }
        json!({"foobar":{"example":"eve-callback"}, "rust_wrapped":fields})
    }
}

#[no_mangle]
pub extern "C" fn sc_logger_open_v1() -> *mut c_void {
    Box::into_raw(Box::<State>::default()).cast()
}

/// # Safety
/// The host exclusively borrows the open context and a readable event.
#[no_mangle]
pub unsafe extern "C" fn sc_logger_event_v1(state: *mut c_void, event: *const Observation,
                                            _data: *const u8, length: usize) -> c_int {
    unsafe { (&mut *state.cast::<State>()).observe(*event, length); }
    0
}

/// # Safety
/// Output must be writable for capacity bytes. The borrowed context, JSON
/// and output are separate and valid until return.
#[no_mangle]
pub unsafe extern "C" fn sc_logger_enrich_v1(state: *mut c_void, id: u64,
        json: *const u8, length: usize, output: *mut u8, capacity: usize) -> isize {
    let input = unsafe { std::slice::from_raw_parts(json, length) };
    let state = unsafe { &*state.cast::<State>() };
    let Ok(bytes) = api::enrich(input, |_, fields| {
        let Value::Object(extra) = state.extra(id) else { return Err(std::io::Error::other("expected fields")) };
        fields.extend(extra);
        Ok(())
    }) else { return 0 };
    if bytes.len() > capacity { return -1 }
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len()); }
    bytes.len() as isize
}

/// # Safety
/// The host transfers the unique open context once and makes no further calls.
#[no_mangle]
pub unsafe extern "C" fn sc_logger_close_v1(state: *mut c_void) -> c_int {
    let state = unsafe { Box::from_raw(state.cast::<State>()) };
    eprintln!("Flows started={} finished={} pending={}",
        state.storage.worker.started, state.storage.worker.finished, state.storage.flows.len());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_is_per_flow_until_close() {
        let mut state = State::default();
        let mut event = Observation { kind: api::FLOW_START, flow_id: 10, ..Default::default() };
        state.observe(event, 0);
        state.observe(Observation { flow_id: 12, ..event }, 0);
        event.kind = api::FLOW_UPDATE;
        state.observe(event, 74);
        assert_eq!(state.extra(10)["rust_wrapped"]["flow_packets"], 1);
        assert_eq!(state.extra(12)["rust_wrapped"]["flow_packets"], 0);
        state.observe(Observation { kind: api::FLOW_END, ..event }, 0);
        assert_eq!(state.extra(10)["rust_wrapped"]["has_flow"], false);
        assert_eq!(state.extra(12)["rust_wrapped"]["has_flow"], true);
    }
}

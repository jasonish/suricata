#[path = "../rust/src/sdp/parser.rs"]
pub mod parser;

use serde_json::{json, Value};

fn fields(mut value: Value) -> Value {
    value.as_object_mut().unwrap().retain(|_, v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty));
    value
}

pub fn log(body: &parser::SdpMessage) -> Value {
    let times: Vec<_> = body.time_description.iter().map(|t| fields(json!({
        "time": t.time, "repeat_time": t.repeat_time
    }))).collect();
    let media: Vec<_> = body.media_description.iter().flatten().map(|m| fields(json!({
        "media": m.media, "media_info": m.session_info, "connection_data": m.connection_data,
        "bandwidths": m.bandwidths, "encryption_key": m.encryption_key, "attributes": m.attributes
    }))).collect();
    fields(json!({"origin": body.origin, "session_name": body.session_name,
        "session_info": body.session_info, "uri": body.uri, "email": body.email,
        "phone_number": body.phone_number, "connection_data": body.connection_data,
        "bandwidths": body.bandwidths, "time_descriptions": times, "timezone": body.time_zone,
        "encryption_key": body.encryption_key, "attributes": body.attributes, "media_descriptions": media}))
}

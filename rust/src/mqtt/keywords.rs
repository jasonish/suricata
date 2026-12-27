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

// written by Sascha Steinbiss <sascha@steinbiss.name>

#[repr(u8)]
#[derive(EnumStringU8)]
pub enum MqttFlag {
    Dup = 0x8,
    Retain = 0x1,
}

pub(super) fn mqtt_flags_parse(s: &str) -> Option<DetectUintData<u8>> {
    detect_parse_uint_bitflags::<u8, MqttFlag>(s, DetectBitflagModifier::Plus, false)
}

#[repr(u8)]
#[derive(EnumStringU8)]
#[allow(non_camel_case_types)]
pub enum MqttConnFlag {
    Username = 0x80,
    Password = 0x40,
    Will = 0x20,
    Will_retain = 0x4,
    Clean_session = 0x2,
}

pub(super) fn mqtt_connflags_parse(s: &str) -> Option<DetectUintData<u8>> {
    detect_parse_uint_bitflags::<u8, MqttConnFlag>(s, DetectBitflagModifier::Plus, false)
}

pub(super) fn mqtt_qos_parse(s: &str) -> Option<u8> {
    s.trim().parse::<u8>().ok().filter(|&qos| qos <= 2)
}

pub(super) fn subscribe_topics(messages: &[MQTTMessage]) -> impl Iterator<Item = &str> {
    messages.iter().filter_map(|msg| match &msg.op {
        MQTTOperation::SUBSCRIBE(sub) => Some(&sub.topics),
        _ => None,
    }).flatten().map(|topic| topic.topic_name.as_str())
}

pub(super) fn unsubscribe_topics(messages: &[MQTTMessage]) -> impl Iterator<Item = &str> {
    messages.iter().filter_map(|msg| match &msg.op {
        MQTTOperation::UNSUBSCRIBE(unsub) => Some(&unsub.topics),
        _ => None,
    }).flatten().map(String::as_str)
}

pub(super) fn mqtt_tx_has_type(messages: &[MQTTMessage], ctx: &DetectUintArrayData<u8>, complete: bool) -> c_int {
    return detect_uint_match_at_index::<MQTTMessage, u8>(
        messages,
        ctx,
        |msg| Some(msg.header.message_type as u8),
        complete,
    );
}

pub(super) fn mqtt_tx_has_flags(messages: &[MQTTMessage], ctx: &DetectUintData<u8>) -> c_int {
    for msg in messages.iter() {
        let mut v = 0;
        if msg.header.retain {
            v |= 1;
        }
        if msg.header.dup_flag {
            v |= 0x8;
        }
        if detect_match_uint(ctx, v) {
            return 1;
        }
    }
    return 0;
}

pub(super) fn mqtt_tx_has_conn_flags(messages: &[MQTTMessage], ctx: &DetectUintData<u8>) -> c_int {
    for msg in messages.iter() {
        if let MQTTOperation::CONNECT(ref cv) = msg.op {
            if detect_match_uint(ctx, cv.rawflags) {
                return 1;
            }
        }
    }
    return 0;
}

pub(super) fn mqtt_tx_has_qos(messages: &[MQTTMessage], qos: u8) -> c_int {
    for msg in messages.iter() {
        if qos == msg.header.qos_level {
            return 1;
        }
    }
    return 0;
}

pub(super) fn mqtt_reason_matches(
    messages: &[MQTTMessage], ctx: &DetectUintArrayData<u8>, complete: bool,
) -> c_int {
    let mut vals = Vec::new();
    for msg in messages.iter() {
        match msg.op {
            MQTTOperation::PUBACK(ref v)
            | MQTTOperation::PUBREL(ref v)
            | MQTTOperation::PUBREC(ref v)
            | MQTTOperation::PUBCOMP(ref v) => {
                if let Some(rcode) = v.reason_code {
                    if ctx.index != DetectUintIndex::Any {
                        vals.push(rcode);
                    } else if detect_match_uint(&ctx.du, rcode) {
                        return 1;
                    }
                }
            }
            MQTTOperation::AUTH(ref v) => {
                if ctx.index != DetectUintIndex::Any {
                    vals.push(v.reason_code);
                } else if detect_match_uint(&ctx.du, v.reason_code) {
                    return 1;
                }
            }
            MQTTOperation::CONNACK(ref v) => {
                if ctx.index != DetectUintIndex::Any {
                    vals.push(v.return_code);
                } else if detect_match_uint(&ctx.du, v.return_code) {
                    return 1;
                }
            }
            MQTTOperation::DISCONNECT(ref v) => {
                if let Some(rcode) = v.reason_code {
                    if ctx.index != DetectUintIndex::Any {
                        vals.push(rcode);
                    } else if detect_match_uint(&ctx.du, rcode) {
                        return 1;
                    }
                }
            }
            MQTTOperation::UNSUBACK(ref unsuback) => {
                if let Some(ref reason_codes) = unsuback.reason_codes {
                    for rc in reason_codes.iter() {
                        if ctx.index != DetectUintIndex::Any {
                            vals.push(*rc);
                        } else if detect_match_uint(&ctx.du, *rc) {
                            return 1;
                        }
                    }
                }
            }
            MQTTOperation::SUBACK(ref suback) => {
                // in SUBACK these are stored as "QOS granted" historically
                for rc in suback.qoss.iter() {
                    if ctx.index != DetectUintIndex::Any {
                        vals.push(*rc);
                    } else if detect_match_uint(&ctx.du, *rc) {
                        return 1;
                    }
                }
            }
            _ => {}
        }
    }

    if ctx.index != DetectUintIndex::Any {
        return detect_uint_match_at_index::<u8, u8>(&vals, ctx, |v| Some(*v), complete);
    } else {
        return 0;
    }
}

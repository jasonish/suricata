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

use super::*;
use crate::detect::uint::DetectUintMode;
use crate::mqtt::mqtt_message::*;
use crate::mqtt::parser::FixedHeader;

include!("flag_tests.rs");

#[test]
fn mqtt_type_test_qos() {
    assert_eq!(mqtt_qos_parse("0"), Some(0));
    assert_eq!(mqtt_qos_parse("   0"), Some(0));
    assert_eq!(mqtt_qos_parse("1"), Some(1));
    assert_eq!(mqtt_qos_parse("2"), Some(2));
    assert_eq!(mqtt_qos_parse("3"), None);
    assert_eq!(mqtt_qos_parse("12"), None);
}

fn header(message_type: MQTTTypeCode) -> FixedHeader {
    FixedHeader { message_type, dup_flag: false, qos_level: 0, retain: false, remaining_length: 0 }
}

#[test]
fn test_multi_unsubscribe() {
    let messages = [["foo", "baar"], ["fieee", "baaaaz"]].map(|topics| MQTTMessage {
        header: header(MQTTTypeCode::UNSUBSCRIBE),
        op: MQTTOperation::UNSUBSCRIBE(MQTTUnsubscribeData {
            message_id: 1,
            topics: topics.into_iter().map(str::to_owned).collect(),
            properties: None,
            properties_truncated: false,
        }),
    });
    let mut topics = unsubscribe_topics(&messages);
    for name in ["foo", "baar", "fieee", "baaaaz"] {
        assert_eq!(topics.next(), Some(name));
    }
    assert_eq!(topics.next(), None);
}

#[test]
fn test_multi_subscribe() {
    let messages = [["foo", "baar"], ["fieee", "baaaaz"]].map(|topics| MQTTMessage {
        header: header(MQTTTypeCode::SUBSCRIBE),
        op: MQTTOperation::SUBSCRIBE(MQTTSubscribeData {
            message_id: 1,
            topics: topics.into_iter().zip([0, 1]).map(|(name, qos)| MQTTSubscribeTopicData {
                topic_name: name.to_owned(), qos,
            }).collect(),
            properties: None,
            properties_truncated: false,
        }),
    });
    let mut topics = subscribe_topics(&messages);
    for name in ["foo", "baar", "fieee", "baaaaz"] {
        assert_eq!(topics.next(), Some(name));
    }
    assert_eq!(topics.next(), None);
}

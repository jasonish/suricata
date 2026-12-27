/* Copyright (C) 2017-2022 Open Information Security Foundation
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

// The old StreamSlice tests measured how many bytes the parser consumed
// and how much of the next record it needed. Check the same result using
// the stream iterator used by normal TCP replay.
fn records(input: &[u8], reverse: bool) -> (usize, Option<usize>, usize) {
    let mut count = 0;
    let (consumed, needed) = crate::stream::length_prefixed(input, 0, |offset, bytes| {
        let start = offset as usize;
        assert_eq!(bytes, &input[start..start + bytes.len()]);
        assert!(parse(bytes, reverse).is_some());
        count += 1;
        Ok(())
    }).unwrap();
    (consumed, needed, count)
}

fn tcp_packet(packet: &[u8], extra: u16) -> Vec<u8> {
    let payload = &packet[42..];
    let mut bytes = (payload.len() as u16 + extra).to_be_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn test_dns_parse_request_tcp_valid() {
    let request = tcp_packet(REQUEST_PACKET, 0);
    assert_eq!(records(&request, false), (request.len(), None, 1));
}

#[test]
fn test_dns_parse_request_tcp_short_payload() {
    assert_eq!(records(&tcp_packet(REQUEST_PACKET, 1), false), (0, Some(52), 0));
}

#[test]
fn test_dns_parse_response_tcp_valid() {
    let response = tcp_packet(RESPONSE_PACKET, 0);
    assert_eq!(records(&response, true), (response.len(), None, 1));
}

#[test]
fn test_dns_parse_response_tcp_short_payload() {
    assert_eq!(records(&tcp_packet(RESPONSE_PACKET, 1), true), (0, Some(103), 0));
}

#[test]
fn test_dns_udp_parser_test_01() {
    assert!(parse(UDP_01, true).is_some());
}

#[test]
fn test_dns_udp_parser_test_02() {
    assert!(parse(UDP_02, true).is_some());
}

#[test]
fn test_dns_udp_parser_test_03() {
    assert!(parse(UDP_03, true).is_some());
}

#[test]
fn test_dns_udp_parser_test_04() {
    assert!(parse(UDP_04, true).is_some());
}

#[test]
fn test_dns_udp_parser_test_05() {
    assert!(parse(UDP_05, true).is_none());
}

#[test]
fn test_dns_tcp_parser_multi_record() {
    assert_eq!(records(TCP_MULTI, false), (TCP_MULTI.len(), None, 20));
}

#[test]
fn test_dns_tcp_parser_split_payload() {
    assert_eq!(records(TCP_SPLIT_1, false), (0, Some(30), 0));
    assert_eq!(records(TCP_SPLIT_2, false), (30, Some(30), 1));
    assert_eq!(records(TCP_SPLIT_3, false), (30, None, 1));
}

#[test]
fn empty_records_and_partial_prefix() {
    assert_eq!(records(&[0], false), (0, Some(2), 0));
    assert_eq!(records(&[0, 0, 0], false), (2, Some(2), 0));
    let mut request = vec![0, 0];
    request.extend_from_slice(TCP_SPLIT_3);
    assert_eq!(records(&request, false), (32, None, 1));
}

#[test]
fn test_dns_event_from_id() {
    assert_eq!(DNSEvent::from_id(0), Some(DNSEvent::MalformedData));
    assert_eq!(DNSEvent::from_id(3), Some(DNSEvent::ZFlagSet));
    assert_eq!(DNSEvent::from_id(99), None);
}

#[test]
fn test_dns_event_to_cstring() {
    assert_eq!(DNSEvent::MalformedData.to_cstring(), "malformed_data\0");
}

#[test]
fn test_dns_event_from_string() {
    let name = "malformed_data";
    let event = DNSEvent::from_string(name).unwrap();
    assert_eq!(event, DNSEvent::MalformedData);
    assert_eq!(event.to_cstring(), format!("{}\0", name));
}

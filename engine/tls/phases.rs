//! Handshake phase tests and the certificate fixture from app-layer-ssl.c.
use super::*;

fn certificates(chain: &[&[u8]]) -> Vec<u8> {
    fn prefixed(input: &[u8]) -> Vec<u8> {
        let length = u32::try_from(input.len()).unwrap().to_be_bytes();
        [&length[1..], input].concat()
    }

    let encoded: Vec<_> = chain.iter().flat_map(|entry| prefixed(entry)).collect();
    [&[11][..], &prefixed(&prefixed(&encoded))].concat()
}

#[test]
fn client_states() {
    let names = ["client_started", "client_hello", "client_cert", "client_data", "client_finished"];
    for (index, name) in names.iter().enumerate() {
        let mapping = &crate::firewall::TLS[0];
        assert_eq!(crate::firewall::validate_state(mapping, name).unwrap(), (index, '='));
        assert_eq!(mapping[index], *name);
        assert!(crate::firewall::validate_state(&crate::firewall::TLS[1], name).is_err());
    }
}

#[test]
fn server_states() {
    let names = ["server_started", "server_hello", "server_cert", "server_data", "server_finished"];
    for (index, name) in names.iter().enumerate() {
        let mapping = &crate::firewall::TLS[1];
        assert_eq!(crate::firewall::validate_state(mapping, name).unwrap(), (index, '='));
        assert_eq!(mapping[index], *name);
        assert!(crate::firewall::validate_state(&crate::firewall::TLS[0], name).is_err());
    }
}

#[test]
fn old_names_gone() {
    for name in ["client_in_progress",
                 "client_hello_done",
                 "client_cert_done",
                 "client_handshake_done",
                 "server_in_progress",
                 "server_hello_done",
                 "server_cert_done",
                 "server_handshake_done"] {
        for mapping in crate::firewall::TLS {
            assert!(crate::firewall::validate_state(&mapping, name).is_err());
        }
    }
}

#[test]
fn failed_parser_preserves_both_phases_at_eof() {
    let mut tx = State::default();
    tx.sides[0].advance(Phase::Hello);
    for status in [super::ParserStatus::Failed, super::ParserStatus::Reported] {
        tx.status = status;
        assert_eq!(tx.progress(0, true), 1);
        assert_eq!(tx.progress(1, true), 0);
    }
}

#[test]
fn monotonic_completion() {
    let mut tx = State::default();
    for dir in 0..2 {
        assert_eq!(tx.progress(dir, true), 4);
        for next in [Phase::Data, Phase::Certificate, Phase::Data] {
            tx.sides[dir].advance(next);
            assert_eq!(tx.progress(dir, false), 3);
        }
        tx.sides[dir].finish();
        tx.sides[dir].advance(Phase::Hello);
        assert_eq!(tx.progress(dir, false), 4);
    }
}

#[test]
fn failed_hello_and_incomplete_chain() {
    let mut tx = State::default();
    tx.handshake(0, b"\x01\x00\x00\x06\x03\x03\x01\x02\x03\x04");
    assert_eq!(tx.progress(0, false), 1);
    assert!(tx.sides[0].random.is_none());
    let mut hello = vec![2, 0, 0, 39, 3, 3];
    hello.extend(0..32);
    hello.extend([1, 0xaa, 0x13, 1, 0]);
    tx.handshake(1, &hello);
    assert_eq!(tx.progress(1, false), 2);
    assert!(tx.sides[1].chain == Chain::Absent);
    tx.handshake(1, b"\x0b\x00\x00\x10\x00\x00\r\x00\x00\nAAAAAAAAAA");
    assert!(tx.sides[1].chain == Chain::Incomplete);
    assert_eq!(tx.progress(1, false), 2);
    assert_eq!(tx.progress(0, false), 1);
}

#[test]
fn key_exchange_direction() {
    let mut tx = State::default();
    let key = b"\x10\x00\x00\x00";
    tx.handshake(1, key);
    assert!(!tx.decided);
    tx.handshake(1, b"\r\x00\x00\x00");
    assert!(tx.requested && tx.decided);
    let mut client = State::default();
    client.handshake(0, key);
    assert!(client.decided && !client.requested);
}

#[test]
fn certificate_chain_skip() {
    let good = hex::decode(CERT).unwrap();
    let parsed = certificate(&good).unwrap();
    let mut tx = State::default();
    let partial = certificates(&[b"AAAAAAAAAA", &good]);
    tx.handshake(1, &partial);
    assert!(tx.sides[1].chain == Chain::Incomplete);
    assert_eq!(tx.progress(1, false), 2);
    assert_eq!(tx.chain, [good.as_slice()]);
    let cert = tx.cert.as_ref().unwrap();
    assert_eq!(cert.subject, parsed.subject);
    assert_eq!(cert.issuerdn, parsed.issuerdn);
    tx.handshake(1, b"\x0e\x00\x00\x00");
    assert!(tx.sides[1].chain == Chain::Incomplete);
    assert_eq!(tx.progress(1, false), 2);
    let full = certificates(&[&good]);
    tx.handshake(0, &full);
    assert!(tx.client.is_some());
    assert!(tx.sides[0].chain == Chain::Final);
    assert_eq!(tx.progress(0, false), 2);
    tx.handshake(1, &full);
    assert!(tx.sides[1].chain == Chain::Incomplete);
    assert_eq!(tx.chain, [good.as_slice()]);
    assert_eq!(tx.progress(1, false), 2);
}

#[test]
fn phased_fragment_and_completion() {
    let good = hex::decode(CERT).unwrap();
    let msg = certificates(&[&good]);
    let mut packets = vec![22, 3, 3, 0, 4];
    packets.extend(&msg[..4]);
    let mut state = State::default();
    assert_eq!(state.feed(1, &packets, Default::default()), packets.len());
    assert_eq!(state.progress(1, false), 2);
    assert!(state.cert.is_none());
    packets.clear();
    packets.extend([22, 3, 3]);
    packets.extend(u16::try_from(msg.len() - 4).unwrap().to_be_bytes());
    packets.extend(&msg[4..]);
    assert_eq!(state.feed(1, &packets, Default::default()), packets.len());
    assert!(state.cert.is_some());
    assert_eq!(state.progress(1, false), 3);
    assert_eq!(state.progress(0, false), 0);
}

#[test]
fn count_only_final_chains() {
    let count = |value| Rule::parse(&format!("alert tls any any -> any any (tls.cert_chain_len:{value}; sid:1;)"));
    assert!(count("4294967295").is_ok());
    assert!(count("4294967296").is_err());
    let zero = count("0").unwrap();
    let one = count("1").unwrap();
    let flow = crate::legacy::established_tcp(443);
    let good = hex::decode(CERT).unwrap();
    for (message, expected) in [
        (None, Some(0)),
        (Some(certificates(&[&good])), Some(1)),
        (Some(certificates(&[b"AAAAAAAAAA", &good])), None),
    ] {
        let mut tx = State::default();
        tx.sides[1].advance(Phase::Certificate);
        assert!(!zero.matches_tls(&flow, &tx, 1, false));
        if let Some(message) = message { tx.handshake(1, &message); }
        tx.sides[1].advance(Phase::Data);
        assert_eq!(tx.server_chain_len(), expected);
        assert_eq!(zero.matches_tls(&flow, &tx, 1, false), expected == Some(0));
        assert_eq!(one.matches_tls(&flow, &tx, 1, false), expected == Some(1));
        tx.sides[1].finish();
        assert_eq!(tx.server_chain_len(), expected);
    }
}

const CERT: &str = concat!(
    "3082030b308201f3a0030201020214161b77a9aee9eaaa2df9bbd6da1392f873f893a0300d06092a864886f70d01010b",
    "050030153113301106035504030c0a636c69656e7474657374301e170d3236303931383033343835365a170d32363039",
    "32303033343835365a30153113301106035504030c0a636c69656e747465737430820122300d06092a864886f70d0101",
    "0105000382010f003082010a0282010100c7dc323c765d8602bd3ec08e6f347ea22c66e4202f1cf46c4db68eed5cdf36",
    "dba8eaf901be209285729c5d19f5a1a6df6017c3bab7ed57991946eeb204fe18176562e2d745b10f0cc86be4634a6bd9",
    "30aef581c5ac5051c6915c78c0742a476baec34b7d54660dd7a181078044ba3002eb823c78bb9f2beb1b1c304102ebf5",
    "9cb3ef43524b541ff30debcc2597da5207df54354b856367d6609f0f88bf7ec9442f34d628ad2d597e56b6735ae0b01c",
    "c9235f2a3c461c277f0e251619b0037105d5c6ed497c90ca94fbe475236717370805b8587f61162491eb0c1c050da545",
    "55032e6015c46bcb681fecbe59bf4a930ba30886e0e95c08233b0fbdc991a148f90203010001a3533051301d0603551d",
    "0e04160414aeedef6ce0f6b7e38cd9377f0b533696065d0f09301f0603551d23041830168014aeedef6ce0f6b7e38cd9",
    "377f0b533696065d0f09300f0603551d130101ff040530030101ff300d06092a864886f70d01010b0500038201010008",
    "2e150217cbf85b4b3147f48d5553a4054673b76a79fc02e48909b93d8cda980d67833000e53bc47cc463a72097748d18",
    "fab1e76713485599deca70e47a3a652808cec393bb95151025677aade8bcfbee94fa096a3ea6b99bd701e44f5369928a",
    "f452bf44fd2680b3ed9d25a899241ed729dea30863442ab9941973b9f3ee67c181dd782f8c1d7eb506972460fb27f14d",
    "852d1e8c13952b5c123ae3315507ddf285c52e282a9b3a89efd6ba0055c26174afccfd447caed8bba7b793c13a0def7e",
    "14673a0b62575e78585c632b792d81614dd2db41e9bd00c826d3ea6b10a98eab64856a55c17865319b4d4484ea601552",
    "6b9d4b145cba4fa2538f2a2cda3696",
);

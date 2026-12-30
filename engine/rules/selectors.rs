//! Protocol inference and content keyword interactions.
use super::{Condition, Rule};
use crate::legacy::{replay, tcp_exchange};

fn compile(signature: &str) -> anyhow::Result<Rule> {
    Rule::compile(signature, &Default::default())
}

#[test]
fn ssh_payloads_and_frames_use_distinct_inspectors() {
    let raw = r#"alert ssh any any -> any any (content:"SSH-"; sid:1;)"#;
    let rule = compile(raw).unwrap();
    assert!(rule.stream_width().is_some());
    assert!(!rule.ssh_record());
    let framed = compile(r#"alert ssh any any -> any any (frame:ssh.record.data; content:"SSH-"; sid:2;)"#).unwrap();
    assert!(framed.ssh_record());
    assert!(framed.stream_width().is_none());
    let packets = tcp_exchange(22, &[(true, b"SSH-2.0-server\r\n"), (false, b"SSH-2.0-client\r\n")]);
    assert_eq!(replay(101, &packets, &[raw]), [1, 1]);
}

#[test]
fn icmp_seq_01() {
    let test = crate::uint::detect_parse_unquote_uint::<u16>("300");
    let (_, field) = test.unwrap();
    assert_eq!((field.arg1, field.mode), (300, crate::uint::DetectUintMode::DetectUintModeEqual));
}

#[test]
fn icmp_seq_02() {
    let test = crate::uint::detect_parse_unquote_uint::<u16>("  300  ");
    let (_, field) = test.unwrap();
    assert_eq!((field.arg1, field.mode), (300, crate::uint::DetectUintMode::DetectUintModeEqual));
}

#[test]
fn icmp_seq_03() {
    let test = crate::uint::detect_parse_unquote_uint::<u16>("badc");
    assert!(test.is_err());
}

#[test]
fn within_01() {
    let frames = tcp_exchange(80, &[(false, b"GET /AllWorkAndNoPlayMakesWillADullBoy HTTP/1.0User-Agent: Wget/1.11.4Accept: */*Host: www.google.comConnection: Keep-AliveDate: Mon, 04 Jan 2010 17:29:39 GMT")]);
    assert_eq!(replay(101, &frames, &[r#"alert tcp any any -> any any (msg:"pcre with within modifier"; pcre:"/AllWorkAndNoPlayMakesWillADullBoy/"; content:"HTTP"; within:5; sid:49; rev:1;)"#]), [49]);
}

#[test]
fn within_02() {
    let frames = tcp_exchange(80, &[(false, b"Zero Five Ten Fourteen")]);
    assert_eq!(replay(101, &frames, &[r#"alert tcp any any -> any any (msg:"pcre with within modifier"; content:"Five"; content:"Ten"; within:3; distance:1; sid:1;)"#]), [1]);
}

#[test]
fn within_extracted() {
    compile(r#"alert tcp any any -> any any ( msg:"test rule"; content:"abc"; http_client_body; byte_extract:2,0,somevar,relative; content:"def"; within:somevar; http_client_body; sid:4; rev:1;)"#).unwrap();
}

#[test]
fn distance_within() {
    let rule = compile(r#"alert tcp any any -> any any (content:"|AA BB|"; content:"|CC DD EE FF 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE|"; distance: 4; within: 19; sid:1; rev:1;)"#).unwrap();
    let c = rule.conditions.iter().find_map(|part| match part {
        Condition::Content(c) => Some(c),
        _ => None,
    }).unwrap();
    let next = c.following.last().unwrap();
    let bounds = next.modifiers.as_deref().unwrap();
    assert_eq!((bounds.distance, bounds.within), (Some(4), Some(19)));
}

#[test]
fn jump_distance() {
    let frames = tcp_exchange(80, &[(true, b"\x01\x00\x00\x00\x00\x00")]);
    assert_eq!(replay(101, &frames, &[r#"alert tcp any any -> any any (msg:"suricata test"; byte_jump:1,2; content:"|00|"; within:1; distance:2; sid:98711212; rev:1;)"#]), [98711212]);
}

#[test]
fn ftp_commands() {
    for name in ["stor", "appe", "stou", "list", "mlsd"] {
        let rule = compile(&format!("alert ftp-data any any -> any any (ftpdata_command:{name}; sid:1;)")).unwrap();
        assert_eq!(rule.ftp_command.unwrap(), name.to_ascii_uppercase());
    }
}

#[test]
fn infer_ftp_data() {
    assert!(compile("alert ip any any -> any any (ftpdata_command:xxx; sid:7; rev:1;)").is_err());
    for &signature in &[
        "alert ip any any -> any any (ftpdata_command:stor; sid:1; rev:1;)",
        "alert ip any any -> any any (ftpdata_command:retr; sid:2; rev:1;)",
        "alert ip any any -> any any (ftpdata_command:appe; sid:3; rev:1;)",
        "alert ip any any -> any any (ftpdata_command:stou; sid:4; rev:1;)",
        "alert ip any any -> any any (ftpdata_command:list; sid:5; rev:1;)",
        "alert ip any any -> any any (ftpdata_command:mlsd; sid:6; rev:1;)",
    ] {
        compile(signature).unwrap_or_else(|e| panic!("{signature}: {e}"));
    }
}

#[test]
fn frame_conflicts() {
    for &signature in &[
        r#"alert tcp-pkt any any -> any any (frame:tls.pdu; content:"a"; sid:1;)"#,
        r#"alert udp any any -> any any (frame:tls.pdu; content:"a"; sid:2;)"#,
        r#"alert smb any any -> any any (frame:tls.pdu; content:"a"; sid:3;)"#,
        r#"alert tcp any any -> any any (frame:tls; content:"a"; sid:4;)"#,
        r#"alert tls any any -> any any (content:"abc"; frame:tls.pdu; content:"a"; sid:5;)"#,
        r#"alert tls any any -> any any (tls.version:1.0; frame:tls.pdu; content:"a"; sid:6;)"#,
        r#"alert tls any any -> any any (frame:smb1.pdu; content:"a"; sid:7;)"#,
    ] {
        assert!(compile(signature).is_err(), "{signature}");
    }
}

#[test]
fn absent_conflicts() {
    for &signature in &[
        r#"alert http any any -> any any (msg:"invalid absent only with negated content"; http.user_agent; absent; content:!"one"; sid:2;)"#,
        r#"alert http any any -> any any (msg:"invalid absent"; http.user_agent; content:!"one"; absent; sid:2;)"#,
        r#"alert http any any -> any any (msg:"invalid absent"; http.user_agent; content:"one"; absent: or_else; sid:2;)"#,
        r#"alert http any any -> any any (msg:"absent without sticky buffer"; content:!"one"; absent: or_else; sid:2;)"#,
        r#"alert websocket any any -> any any (msg:"absent with frame"; frame: websocket.pdu; absent: or_else; content:!"one"; sid:2;)"#,
    ] {
        assert!(compile(signature).is_err(), "{signature}");
    }
}

#[test]
fn ja4_protocols() {
    for &signature in &[
        r#"alert ip any any -> any any (sid: 1; file.data; content: "toto"; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918";)"#,
        r#"alert ip any any -> any any (sid: 1; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918"; file.data; content: "toto";)"#,
        r#"alert smb any any -> any any (sid: 1; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918";)"#,
        r#"alert ip any any -> any any (sid: 1; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918"; smb.share; content:"toto";)"#,
        r#"alert ip any any -> any any (sid: 1; smb.share; content:"toto"; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918";)"#,
    ] {
        assert!(compile(signature).is_err(), "{signature}");
    }
    for &signature in &[
        r#"alert ip any any -> any any (sid: 1; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918";)"#,
        r#"alert quic any any -> any any (sid: 2; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918";)"#,
        r#"alert tls any any -> any any (sid: 3; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918";)"#,
        r#"alert ip any any -> any any (sid: 4; ja4.hash; content: "q13d0310h3_55b375c5d22e_cd85d2d88918"; quic.version; content:"|00|";)"#,
    ] {
        if cfg!(feature = "ja4") {
            compile(signature).unwrap_or_else(|e| panic!("{signature}: {e}"));
        } else {
            assert!(compile(signature).is_err(), "{signature}");
        }
    }
}

#[test]
fn unused_transform() {
    assert!(compile(r#"alert tcp any any -> any any (file_data; compress_whitespace;  pkt_data; content:"in pkt data"; sid:1;)"#).is_err());
}

#[test]
fn protocol_keyword_order() {
    let rule = |body: &str| compile(&format!("alert tcp any any -> any any ({body}; sid:1;)"));
    for field in [r#"tls.sni; content:"example""#, r#"quic.version; content:"a""#, "ftpdata_command:stor"] {
        assert!(rule(&format!("app-layer-protocol:tls; {field}")).is_ok());
        assert!(rule(&format!("{field}; app-layer-protocol:tls")).is_err());
    }
    assert_eq!(rule(r#"ja4.hash; content:"_"; app-layer-protocol:quic"#).is_ok(), cfg!(feature = "ja4"));
}

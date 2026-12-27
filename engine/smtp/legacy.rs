//! Command queues, parser progress, events and MIME assertions from
//! src/app-layer-smtp.c. The Rust queue removes acknowledged commands.
use super::*;
use Command::*;

fn new_session() -> State {
    State { settings: Settings::load(&BTreeMap::new()), ..Default::default() }
}

fn deliver(state: &mut State, dir: usize, data: &[u8], commands: &[Command], data_mode: bool, pipeline: bool) {
    assert_eq!(state.feed(dir, data), data.len());
    assert!(state.greeted);
    assert!(state.replies.iter().map(|(_, c)| c).eq(commands), "queue after {data:?}");
    assert_eq!(state.in_data || state.upgrading() || state.remaining > 0, data_mode);
    assert_eq!(state.pipelining, pipeline);
}

#[test]
fn parser01() {
    let mut state = new_session();
    deliver(&mut state, 1, b"220 mx.google.com ESMTP d15sm986283wfl.6\r\n", &[], false, false);
    deliver(&mut state, 0, b"EHLO [192.168.0.158]\r\n", &[Other], false, false);
    deliver(&mut state, 1,
        b"250-mx.google.com at your service, [117.198.115.50]\r\n250-SIZE 35882577\r\n250-8BITMIME\r\n250-STARTTLS\r\n250 ENHANCEDSTATUSCODES\r\n",
        &[], false, false);
    deliver(&mut state, 0, b"STARTTLS\r\n", &[StartTls], false, false);
    deliver(&mut state, 1, b"220 2.0.0 Ready to start TLS\r\n", &[], true, false);
    assert!(state.upgrading() && state.stopped);
}

#[test]
fn parser02() {
    let mut state = new_session();
    deliver(&mut state, 1, b"220 mx.google.com ESMTP d15sm986283wfl.6\r\n", &[], false, false);
    deliver(&mut state, 0, b"EHLO boo.com\r\n", &[Other], false, false);
    deliver(&mut state, 1,
        b"250-poona_slack_vm1.localdomain\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN\r\n",
        &[], false, false);
    deliver(&mut state, 0, b"MAIL FROM:asdff@asdf.com\r\n", &[Other], false, false);
    deliver(&mut state, 1, b"250 2.1.0 Ok\r\n", &[], false, false);
    deliver(&mut state, 0, b"RCPT TO:bimbs@gmail.com\r\n", &[Other], false, false);
    deliver(&mut state, 1, b"250 2.1.5 Ok\r\n", &[], false, false);
    deliver(&mut state, 0, b"DATA\r\n", &[Data], false, false);
    deliver(&mut state, 1, b"354 End data with <CR><LF>.<CR><LF>\r\n", &[], true, false);
    deliver(&mut state, 0, b"FROM:asdff@asdf.com\r\n", &[], true, false);
    deliver(&mut state, 0, b"TO:bimbs@gmail.com\r\n", &[], true, false);
    deliver(&mut state, 0, b"\r\n", &[], true, false);
    deliver(&mut state, 0, b"this is test mail1\r\n", &[], true, false);
    deliver(&mut state, 0, b".\r\n", &[Body], false, false);
    deliver(&mut state, 1, b"250 2.0.0 Ok: queued as 6A1AF20BF2\r\n", &[], false, false);
    deliver(&mut state, 0, b"MAIL FROM:asdfg@asdf.com\r\n", &[Other], false, false);
    deliver(&mut state, 1, b"250 2.1.0 Ok\r\n", &[], false, false);
    deliver(&mut state, 0, b"RCPT TO:bimbs@gmail.com\r\n", &[Other], false, false);
    deliver(&mut state, 1, b"250 2.1.5 Ok\r\n", &[], false, false);
    deliver(&mut state, 0, b"DATA\r\n", &[Data], false, false);
    deliver(&mut state, 1, b"354 End data with <CR><LF>.<CR><LF>\r\n", &[], true, false);
    deliver(&mut state, 0, b"FROM:asdfg@gmail.com\r\n", &[], true, false);
    deliver(&mut state, 0, b"TO:bimbs@gmail.com\r\n", &[], true, false);
    deliver(&mut state, 0, b"\r\n", &[], true, false);
    deliver(&mut state, 0, b"this is test mail2\r\n", &[], true, false);
    deliver(&mut state, 0, b".\r\n", &[Body], false, false);
    deliver(&mut state, 1, b"250 2.0.0 Ok: queued as 28CFF20BF2\r\n", &[], false, false);
    deliver(&mut state, 0, b"QUIT\r\n", &[Quit], false, false);
    deliver(&mut state, 1, b"221 2.0.0 Bye\r\n", &[], false, false);
}

#[test]
fn parser03() {
    let mut state = new_session();
    deliver(&mut state, 1, b"220 poona_slack_vm1.localdomain ESMTP Postfix\r\n", &[], false, false);
    deliver(&mut state, 0, b"EHLO boo.com\n", &[Other], false, false);
    deliver(&mut state, 1,
        b"250-poona_slack_vm1.localdomain\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN\r\n",
        &[], false, true);
    deliver(&mut state, 0,
        b"MAIL FROM:pbsf@asdfs.com\r\nRCPT TO:pbsf@asdfs.com\r\nDATA\r\nImmediate data\r\n",
        &[Other, Other, Data], true, true);
    deliver(&mut state, 1,
        b"250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n354 End data with <CR><LF>.<CR><LF>\r\n",
        &[], true, true);
}

#[test]
fn parser04() {
    let mut state = new_session();
    deliver(&mut state, 1, b"220 poona_slack_vm1.localdomain ESMTP Postfix\r\n", &[], false, false);
    deliver(&mut state, 0, b"220 poona_slack_vm1.localdomain ESMTP Postfix\r\n", &[Other], false, false);
}

#[test]
fn parser05() {
    let mut state = new_session();
    deliver(&mut state, 1, b"220 poona_slack_vm1.localdomain ESMTP Postfix\r\n", &[], false, false);
    deliver(&mut state, 0, b"EHLO boo.com\r\n", &[Other], false, false);
    deliver(&mut state, 1,
        b"250-poona_slack_vm1.localdomain\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN\r\n",
        &[], false, true);
    deliver(&mut state, 0, b"STARTTLS\r\n", &[StartTls], false, true);
    deliver(&mut state, 1, b"502 5.5.2 Error: command not recognized\r\n", &[], false, true);
    assert!(!state.upgrading() && !state.stopped);
    assert!(state.events.contains("TLS_REJECTED"));
    deliver(&mut state, 0, b"QUIT\r\n", &[Quit], false, true);
    deliver(&mut state, 1, b"221 2.0.0 Bye\r\n", &[], false, true);
}

#[test]
fn parser06() {
    let mut state = new_session();
    deliver(&mut state, 1,
        b"220 bay0-mc6-f10.bay0.hotmail.com Sending unsolicited commercial or bulk e-mail to Microsoft's computer network is prohibited. Other restrictions are found at http://privacy.msn.com/Anti-spam/. Violations will result in use of equipment located in California and other states. Fri, 16 Feb 2007 05:03:23 -0800 \r\n",
        &[], false, false);
    deliver(&mut state, 0, b"EHLO EXCHANGE2.cgcent.miami.edu\r\n", &[Other], false, false);
    deliver(&mut state, 1,
        b"250-bay0-mc6-f10.bay0.hotmail.com (3.3.1.4) Hello [129.171.32.59]\r\n250-SIZE 29696000\r\n250-8bitmime\r\n250-BINARYMIME\r\n250-CHUNKING\r\n250-AUTH LOGIN\r\n250-AUTH=LOGIN\r\n250 OK\r\n",
        &[], false, false);
    deliver(&mut state, 0, b"MAIL FROM:asdff@asdf.com\r\n", &[Other], false, false);
    deliver(&mut state, 1, b"250 2.1.0 Ok\r\n", &[], false, false);
    deliver(&mut state, 0, b"RCPT TO:bimbs@gmail.com\r\n", &[Other], false, false);
    deliver(&mut state, 1, b"250 2.1.5 Ok\r\n", &[], false, false);
    deliver(&mut state, 0, b"BDAT 51\r\n", &[Chunk], true, false);
    assert_eq!(state.remaining, 51);
    deliver(&mut state, 0, b"FROM:asdff@asdf.ff@asdf.ff@asd\r\n", &[Chunk], true, false);
    assert_eq!(state.remaining, 19);
    deliver(&mut state, 0, b"FROM:asdff@asdf.f\r\n", &[Chunk], false, false);
    assert_eq!(state.remaining, 0);
}

#[test]
fn parser12() {
    let mut state = new_session();
    let flow = crate::legacy::established_tcp(25);
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"SMTP event handling"; app-layer-event: smtp.invalid_reply; sid:1;)"#).unwrap();
    let data = b"EHLO boo.com\r\n";
    assert_eq!(state.feed(0, data), data.len());
    assert!(!state.stopped);
    assert!(!rule.matches_smtp(&flow, &state, 0));
    let data = b"188\r\n";
    assert_eq!(state.feed(1, data), data.len());
    assert!(state.stopped);
    assert!(rule.matches_smtp(&flow, &state, 1));
}

#[test]
fn parser13() {
    let mut state = new_session();
    let flow = crate::legacy::established_tcp(25);
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"SMTP event handling"; app-layer-event: smtp.invalid_pipelined_sequence; sid:1;)"#).unwrap();
    let data = b"EHLO boo.com\r\n";
    assert_eq!(state.feed(0, data), data.len());
    assert!(!state.stopped);
    assert!(!rule.matches_smtp(&flow, &state, 0));
    let data = b"250\r\n";
    assert_eq!(state.feed(1, data), data.len());
    assert!(!state.stopped);
    assert!(!rule.matches_smtp(&flow, &state, 1));
    let data = b"MAIL FROM:pbsf@asdfs.com\r\nRCPT TO:pbsf@asdfs.com\r\nDATA\r\nSTARTTLS\r\n";
    assert_eq!(state.feed(0, data), data.len());
    assert!(!state.stopped);
    assert!(rule.matches_smtp(&flow, &state, 0));
}

#[test]
fn parser14() {
    let mut state = new_session();
    deliver(&mut state, 1, b"220 mx.google.com ESMTP d15sm986283wfl.6\r\n", &[], false, false);
    deliver(&mut state, 0, b"EHLO boo.com\r\n", &[Other], false, false);
    deliver(&mut state, 1,
        b"250-poona_slack_vm1.localdomain\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250 DSN\r\n",
        &[], false, false);
    assert_eq!(state.helo.as_deref(), Some("boo.com"));
    deliver(&mut state, 0, b"MAIL FROM:asdff@asdf.com\r\n", &[Other], false, false);
    deliver(&mut state, 1, b"250 2.1.0 Ok\r\n", &[], false, false);
    assert_eq!(state.sender.as_deref(), Some("asdff@asdf.com"));
    deliver(&mut state, 0, b"RCPT TO:bimbs@gmail.com\r\n", &[Other], false, false);
    deliver(&mut state, 1, b"250 2.1.5 Ok\r\n", &[], false, false);
    deliver(&mut state, 0, b"DATA\r\n", &[Data], false, false);
    deliver(&mut state, 1, b"354 End data with <CR><LF>.<CR><LF>\r\n", &[], true, false);
    deliver(&mut state, 0,
        b"MIME-Version: 1.0\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"test.exe\";\r\n\r\nTVoAAFBFAABMAQEAaipYwwAAAAAAAAAABAADAQsBCAABAACAAAAAAHkAAAAMAAAAeQAAAAwAAAAAAEAABAAAAAQAAAB0AAAAIAAAAAQAAAAAAAAABAEAAIgAAAAAAAAAAgAAAAAAAAAAAAAAAAAAAAAAAABcXDY2LjkzLjY4LjZcegAAOA==\r\n",
        &[], true, false);
    assert_eq!(state.open_file().unwrap().0, "test.exe");
    deliver(&mut state, 0, b"\r\n.\r\n", &[Body], false, false);
    assert_eq!(state.files.len(), 1);
    let file = &state.files[0];
    assert_eq!(file.name, "test.exe");
    assert_eq!(file.data.len(), 133);
    assert_eq!(file.data, b"MZ\x00\x00PE\x00\x00L\x01\x01\x00j*X\xc3\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x03\x01\x0b\x01\x08\x00\x01\x00\x00\x80\x00\x00\x00\x00y\x00\x00\x00\x0c\x00\x00\x00y\x00\x00\x00\x0c\x00\x00\x00\x00\x00@\x00\x04\x00\x00\x00\x04\x00\x00\x00t\x00\x00\x00 \x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x04\x01\x00\x00\x88\x00\x00\x00\x00\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\\\\66.93.68.6\\z\x00\x008");
    deliver(&mut state, 1, b"250 2.0.0 Ok: queued as 6A1AF20BF2\r\n", &[], false, false);
    deliver(&mut state, 0, b"QUIT\r\n", &[Quit], false, false);
    deliver(&mut state, 1, b"221 2.0.0 Bye\r\n", &[], false, false);
}

const SMALL: &[u8] = b"<a@b.c>";
const COST: usize = 4 * std::mem::size_of::<usize>() + SMALL.len();

fn shared_limit(count: bool) {
    let mut state = new_session();
    let limit = if count {
        state.settings.max_rcpt = Some(2);
        state.settings.max_rcpt_size = Some(0);
        "TOO_MANY_RECIPIENTS"
    } else {
        state.settings.max_rcpt_size = Some((2 * COST) as u32);
        "MAX_RCPT_SIZE_EXCEEDED"
    };
    state.recipient(SMALL);
    state.recipient(SMALL);
    assert!(!state.recipient_limit_reached);
    state.recipient(SMALL);
    if !count { state.recipient(SMALL); }
    assert_eq!(state.recipients.len(), 2);
    assert_eq!(state.recipient_usage(), (2, 2 * COST));
    assert!(state.recipient_limit_reached);
    assert_eq!(state.anomalies, [limit]);

    state.next();
    state.recipient(SMALL);
    assert!(state.recipients.is_empty() && state.recipient_limit_reached);
    assert_eq!(state.previous.pop_front().unwrap().id, 0);
    assert_eq!(state.recipient_usage(), (0, 0));
    state.next();
    state.recipient(SMALL);
    if count { state.recipient(SMALL); }
    let expected = if count { 2 } else { 1 };
    assert_eq!(state.recipients.len(), expected);
    assert!(!state.recipient_limit_reached);
    state.settings.max_rcpt = Some(0);
    state.settings.max_rcpt_size = Some(0);
    for _ in 0..8 { state.recipient(SMALL); }
    assert_eq!(state.recipients.len(), expected + 8);
    assert!(!state.recipient_limit_reached);
}

#[test]
fn parser15() {
    shared_limit(false);
}

#[test]
fn parser16() {
    shared_limit(true);
}

#[test]
fn parser17() {
    let mut state = new_session();
    state.settings.max_rcpt_size = Some((2 * COST) as u32);
    state.settings.max_rcpt = Some(0);
    state.recipient(SMALL);
    state.recipient(b"<aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@b.c>");
    assert!(state.recipient_limit_reached);
    state.recipient(SMALL);
    assert_eq!(state.recipient_usage(), (1, COST));
    assert_eq!(state.anomalies, ["MAX_RCPT_SIZE_EXCEEDED"]);
}

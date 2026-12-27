fn be32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// A complete RPC/nfs v4 COMPOUND request record (AUTH_UNIX creds, NULL
/// verifier) carrying `compound` as program data, so the record path can be
/// driven without a stream. The RPC marker excludes itself, so it holds
/// xid + msgtype + the fixed header body + the program data.
fn v4_compound_record(xid: u32, compound: &[u8]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&be32(2)); // rpcver
    body.extend_from_slice(&be32(100003)); // program: NFS
    body.extend_from_slice(&be32(4)); // progver
    body.extend_from_slice(&be32(NFSPROC4_COMPOUND)); // procedure
    body.extend_from_slice(&be32(1)); // creds flavor: AUTH_UNIX
    body.extend_from_slice(&be32(16)); // creds length
    body.extend_from_slice(&[0u8; 16]); // stamp, machine name, uid, gid
    body.extend_from_slice(&be32(0)); // verifier flavor: NULL
    body.extend_from_slice(&be32(0)); // verifier length
    let frag_len = (4 + 4 + body.len() + compound.len()) as u32;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&(frag_len | 0x8000_0000).to_be_bytes()); // last frag
    buf.extend_from_slice(&be32(xid));
    buf.extend_from_slice(&be32(0)); // msgtype: CALL
    buf.extend_from_slice(&body);
    buf.extend_from_slice(compound);
    buf
}

/// v4 compound head: empty XDR string tag + minor version + op count
fn compound_head(ops_cnt: u32) -> Vec<u8> {
    let mut v = be32(0).to_vec(); // tag length 0
    v.extend_from_slice(&be32(0)); // minor version
    v.extend_from_slice(&be32(ops_cnt));
    v
}

/// v4 PUTFH op with a 16 byte handle
fn putfh_op() -> Vec<u8> {
    let mut v = be32(NFSPROC4_PUTFH).to_vec();
    v.extend_from_slice(&be32(16));
    v.extend_from_slice(&[0u8; 16]);
    v
}

/// v4 WRITE op that claims `write_len` bytes but carries none
fn write_op(write_len: u32) -> Vec<u8> {
    let mut v = be32(NFSPROC4_WRITE).to_vec();
    v.extend_from_slice(&be32(1)); // stateid seqid
    v.extend_from_slice(&[0u8; 12]); // stateid other
    v.extend_from_slice(&[0u8; 8]); // offset
    v.extend_from_slice(&be32(2)); // stable: FILE_SYNC
    v.extend_from_slice(&be32(write_len));
    v
}

/// A CALL record with RPCSEC_GSS creds (procedure 0 = RPCSEC_GSS_DATA, the
/// given service) and `envelope` as prog_data.
fn gss_v4_record(xid: u32, service: u32, envelope: &[u8]) -> Vec<u8> {
    let mut creds: Vec<u8> = Vec::new();
    creds.extend_from_slice(&be32(1)); // rpc_gss_version
    creds.extend_from_slice(&be32(0)); // procedure: RPCSEC_GSS_DATA
    creds.extend_from_slice(&be32(1)); // sequence number
    creds.extend_from_slice(&be32(service));
    creds.extend_from_slice(&be32(16)); // context handle length
    creds.extend_from_slice(&[0u8; 16]);
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&be32(2)); // rpcver
    body.extend_from_slice(&be32(100003)); // program: NFS
    body.extend_from_slice(&be32(4)); // progver
    body.extend_from_slice(&be32(NFSPROC4_COMPOUND)); // procedure
    body.extend_from_slice(&be32(6)); // creds flavor: RPCSEC_GSS
    body.extend_from_slice(&be32(creds.len() as u32));
    body.extend_from_slice(&creds);
    body.extend_from_slice(&be32(0)); // verifier flavor: NULL
    body.extend_from_slice(&be32(0)); // verifier length
    let frag_len = (4 + 4 + body.len() + envelope.len()) as u32;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&(frag_len | 0x8000_0000).to_be_bytes());
    buf.extend_from_slice(&be32(xid));
    buf.extend_from_slice(&be32(0)); // msgtype: CALL
    buf.extend_from_slice(&body);
    buf.extend_from_slice(envelope);
    buf
}

/// Integrity envelope per RFC 2203 5.3.2.2: length of the wrapped body
/// (sequence number + arguments), sequence number, arguments, checksum.
fn gss_envelope(len: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&be32(len));
    v.extend_from_slice(&be32(1));
    v.extend_from_slice(data);
    v
}

fn gss_v4_reply_record(xid: u32, envelope: &[u8]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&be32(xid));
    body.extend_from_slice(&be32(1)); // msgtype: REPLY
    body.extend_from_slice(&be32(0)); // reply_state: ACCEPTED
    body.extend_from_slice(&be32(0)); // verifier flavor: NULL
    body.extend_from_slice(&be32(0)); // verifier length
    body.extend_from_slice(&be32(0)); // accept_state
    let frag_len = (body.len() + envelope.len()) as u32;
    let mut buf: Vec<u8> = Vec::new();
    buf.extend_from_slice(&(frag_len | 0x8000_0000).to_be_bytes());
    buf.extend_from_slice(&body);
    buf.extend_from_slice(envelope);
    buf
}

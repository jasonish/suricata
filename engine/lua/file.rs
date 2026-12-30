//! A file log callback sees file metadata, never the stored object or path.
use mlua::{UserData, UserDataMethods};
use md5::Digest as _;
use sha2::Digest as _;
use crate::config::outputs::FileOptions;

#[derive(Clone, Default)]
pub(crate) struct Info {
    pub protocol: &'static str,
    pub tx: usize,
    name: Option<Vec<u8>>,
    size: u64,
    closed: bool,
    magic: Option<String>,
    stored: Option<u64>,
    md5: Option<String>,
    sha1: Option<String>,
    sha256: Option<String>,
}

impl Info {
    // SMB has already assembled the metadata at the file tracker.
    // An absent name is reported by Lua as a zero-length string.
    pub(super) fn smb(file: &serde_json::Value) -> Self {
        let string = |key: &str| file[key].as_str().map(String::from);
        Self {
            protocol: "smb", tx: file["tx_id"].as_u64().unwrap_or_default() as usize,
            name: Some(file["filename"].as_str().unwrap_or_default().as_bytes().to_vec()),
            size: file["size"].as_u64().unwrap_or_default(), closed: file["state"] == "CLOSED",
            stored: file["file_id"].as_u64(), magic: string("magic"), md5: string("md5"),
            sha1: string("sha1"), sha256: string("sha256"),
        }
    }
}

impl FileOptions {
    fn finish(&self, mut info: Info, data: Option<&[u8]>, hashes: crate::rules::FileHashes) -> Info {
        if let (None, Some(database), Some(bytes)) = (&info.magic, &self.magic, data) {
            info.magic = crate::http::magic(database, bytes, true);
        }
        if let Some(bytes) = data.filter(|b| self.hashing && b.len() as u64 == info.size) {
            if info.closed && (self.hashes.md5 || hashes.md5) { info.md5 = Some(hex::encode(md5::Md5::digest(bytes))); }
            if info.closed && (self.hashes.sha1 || hashes.sha1) { info.sha1 = Some(hex::encode(sha1::Sha1::digest(bytes))); }
            if self.hashes.sha256 || hashes.sha256 || self.store || info.stored.is_some() {
                info.sha256 = Some(hex::encode(sha2::Sha256::digest(bytes)));
            }
        }
        info
    }

    pub(super) fn whole(&self, flow: &crate::flow::Flow, tx: &crate::http2::Transaction,
                 whole: &crate::ranges::Complete) -> Info {
        let info = Info { tx: tx.id, protocol: "http2", stored: whole.stored.map(|s| s.id),
            name: tx.sides[0].field(b":path").map(Vec::from),
            magic: flow.magic_db(1, whole.magic_inspected.get()).and_then(|db| crate::http::magic(db, whole, true)),
            size: whole.len() as u64, closed: true, ..Info::default() };
        self.finish(info, Some(whole), flow.file_hashes)
    }

    pub(super) fn http(&self, item: crate::http::Event) -> Info {
        let (tx, reverse) = (item.tx, item.reverse);
        let mut info = Info { tx: item.id, protocol: "http", stored: item.stored.map(|s| s.id), ..Info::default() };
        let data = if let Some(part) = item.part {
            info.name = Some(part.name.clone());
            info.size = part.data.len() as u64;
            info.closed = part.closed;
            Some(part.data)
        } else {
            info.name = crate::http::filename(tx, reverse).map(|p| p.into_owned());
            let entity = item.entity();
            info.size = entity.size;
            info.closed = entity.complete;
            item.file_data()
        };
        info.magic = data.and_then(|bytes| item.file_type(bytes, true));
        self.finish(info, data, item.flow.file_hashes)
    }

    pub(super) fn nfs(&self, tx: &crate::nfs::Transaction, data: &[u8]) -> Info {
        let info = Info { tx: (tx.id - 1) as usize, protocol: "nfs", name: Some(tx.name.clone()),
            magic: tx.magic.clone(),
            size: data.len() as u64, closed: tx.last && !tx.truncated, stored: tx.stored.map(|s| s.id),
            ..Info::default() };
        let default = tx.hashes && !self.hashes.any();
        let hashes = crate::rules::FileHashes { md5: default, sha1: default, sha256: default };
        let mut info = self.finish(info, Some(data), hashes);
        if !info.closed && info.stored.is_none() { info.sha256 = None; }
        info
    }

    pub(super) fn smtp(&self, tx: &crate::smtp::State, file: &crate::mail_part::File) -> Info {
        let info = Info { tx: tx.id, protocol: "smtp", name: Some(file.name.as_bytes().to_vec()),
            magic: file.magic.get().cloned(),
            size: file.data.len() as u64, closed: !file.truncated, stored: file.stored, ..Info::default() };
        self.finish(info, Some(&file.data), tx.file_hashes)
    }

    pub(super) fn ftp(&self, file: &crate::ftp::data::Transfer, flow: &crate::flow::Flow) -> Info {
        let info = Info { protocol: "ftp-data", name: file.filename.as_ref().map(|s| s.as_bytes().to_vec()),
            magic: file.magic.clone(),
            size: file.size as u64, closed: file.closed && !file.truncated, stored: file.stored.map(|s| s.id), ..Info::default() };
        self.finish(info, Some(&file.bytes), flow.file_hashes)
    }

    pub(super) fn http2(&self, tx: &crate::http2::Transaction, dir: usize,
            flow: &crate::flow::Flow, stored: Option<crate::ranges::Stored>) -> Info {
        let hashes = flow.file_hashes;
        let side = &tx.sides[dir];
        let mut info = Info { tx: tx.id, protocol: "http2", name: Some(Vec::new()),
            stored: stored.map(|s| s.id), size: side.length as u64, closed: side.file_closed(),
            magic: flow.magic_db(dir, side.magic_inspected.get()).or(self.magic.as_deref())
                .and_then(|db| crate::http::magic(db, &side.body, true)),
            ..Info::default() };
        // The parser's running digests include DATA beyond the retained
        // inspection window. Never hash a short prefix as the full body.
        if self.hashing {
            if self.hashes.md5 || hashes.md5 { info.md5 = side.md5.map(hex::encode); }
            if self.hashes.sha1 || hashes.sha1 { info.sha1 = side.sha1.map(hex::encode); }
            if self.hashes.sha256 || hashes.sha256 || self.store || stored.is_some() {
                info.sha256 = stored.map(|s| s.digest).or(side.sha256).map(hex::encode);
            }
        }
        info
    }
}

impl UserData for Info {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("file_id", |_, f, ()| Ok(f.stored.unwrap_or(0)));
        m.add_method("tx_id", |_, f, ()| Ok(f.tx));
        m.add_method("name", |lua, f, ()| f.name.as_ref().map(|n| lua.create_string(n)).transpose());
        m.add_method("size", |_, f, ()| Ok(f.size));
        m.add_method("magic", |_, f, ()| Ok(f.magic.clone()));
        m.add_method("md5", |_, f, ()| Ok(f.md5.clone()));
        m.add_method("sha1", |_, f, ()| Ok(f.sha1.clone()));
        m.add_method("sha256", |_, f, ()| Ok(f.sha256.clone()));
        m.add_method("get_state", |_, f, ()| Ok(if f.closed { "CLOSED" } else { "TRUNCATED" }));
        m.add_method("is_stored", |_, f, ()| Ok(f.stored.is_some()));
    }
}

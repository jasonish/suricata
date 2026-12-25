// SPDX-FileCopyrightText: Copyright 2026 Open Information Security Foundation
// SPDX-License-Identifier: GPL-2.0-only

//! Extraction of rule archives.

use std::collections::BTreeMap;
use std::io::Read;

use crate::bail;
use crate::error::Error;
use crate::error::Result;

const TAR_BLOCK_SIZE: usize = 512;

/// The files of an archive by name.
pub type Files = BTreeMap<String, Vec<u8>>;

/// Extract an archive: a zip file, or a tar file that may be compressed with
/// gzip, bzip2 or xz.
///
/// Returns None if not an archive.
pub fn extract(buf: &[u8]) -> Result<Option<Files>> {
    let decompressed = |name: &str, reader: &mut dyn Read| {
        let mut out = vec![];
        match reader.read_to_end(&mut out) {
            Ok(_) => Ok(out),
            Err(err) => bail!("failed to decompress {} file: {}", name, err),
        }
    };
    let tar = if buf.starts_with(b"\x1f\x8b") {
        decompressed("gzip", &mut flate2::read::MultiGzDecoder::new(buf))?
    } else if buf.starts_with(b"BZh") {
        decompressed("bzip2", &mut bzip2::read::MultiBzDecoder::new(buf))?
    } else if buf.starts_with(b"\xfd7zXZ\0") {
        let mut out = vec![];
        lzma_rs::xz_decompress(&mut &buf[..], &mut out)
            .map_err(|err| Error::new(format!("failed to decompress xz file: {err:?}")))?;
        out
    } else if buf.starts_with(b"PK\x03\x04") || buf.starts_with(b"PK\x05\x06") {
        return extract_zip(buf).map(Some);
    } else if is_tar(buf) {
        return extract_tar(buf).map(Some);
    } else {
        return Ok(None);
    };
    extract_tar(&tar).map(Some)
}

fn is_tar(buf: &[u8]) -> bool {
    let Some(block) = buf.get(..TAR_BLOCK_SIZE) else {
        return false;
    };
    let header = tar::Header::from_byte_slice(block);
    // The checksum is calculated with its own field, at 148 to 156, being
    // all spaces.
    let checksum: u32 = block
        .iter()
        .enumerate()
        .map(|(i, &b)| match i {
            148..=155 => u32::from(b' '),
            _ => u32::from(b),
        })
        .sum();
    header.cksum().is_ok_and(|expected| expected == checksum)
}

fn extract_tar(buf: &[u8]) -> Result<Files> {
    let failed = |err: std::io::Error| Error::new(format!("failed to read tar file: {err}"));
    let mut files = Files::new();
    for entry in tar::Archive::new(buf).entries().map_err(failed)? {
        let mut entry = entry.map_err(failed)?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let mut contents = vec![];
        entry.read_to_end(&mut contents).map_err(failed)?;
        add_file(&mut files, &name, contents);
    }
    Ok(files)
}

fn extract_zip(buf: &[u8]) -> Result<Files> {
    let failed = |err: rawzip::Error| Error::new(format!("failed to read zip file: {err}"));
    let archive = rawzip::ZipArchive::from_slice(buf).map_err(failed)?;
    let mut files = Files::new();
    let mut entries = archive.entries();
    while let Some(entry) = entries.next_entry().map_err(failed)? {
        if entry.is_dir() {
            continue;
        }
        let path = entry.file_path();
        let name = String::from_utf8_lossy(path.as_bytes()).into_owned();
        if entry.flags().is_encrypted() {
            bail!("failed to read zip file: {} is encrypted", name);
        }
        let data = archive.get_entry(entry.wayfinder()).map_err(failed)?;
        let decoder: Box<dyn Read> = match entry.compression_method() {
            rawzip::CompressionMethod::STORE => Box::new(data.data()),
            rawzip::CompressionMethod::DEFLATE => {
                Box::new(flate2::bufread::DeflateDecoder::new(data.data()))
            }
            method => bail!(
                "failed to read zip file: {} has unsupported compression method {:?}",
                name,
                method
            ),
        };
        let mut contents = vec![];
        data.verifying_reader(decoder)
            .read_to_end(&mut contents)
            .map_err(|err| Error::new(format!("failed to read zip file: {name}: {err}")))?;
        add_file(&mut files, &name, contents);
    }
    Ok(files)
}

fn add_file(files: &mut Files, name: &str, contents: Vec<u8>) {
    match normalize(name.trim_start_matches('/')) {
        Some(name) if !name.is_empty() => {
            files.insert(name, contents);
        }
        _ => crate::warning!("Ignoring file with invalid name in archive: {}", name),
    }
}

/// Normalize a relative path by resolving `.` and `..`.
///
/// Returns None if the path is absolute, or is outside of the directory its
/// relative to.
pub fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = vec![];
    if path.starts_with('/') {
        return None;
    }
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            // Would be a separator or a drive on Windows.
            part if cfg!(windows) && part.contains(['\\', ':']) => return None,
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod test {
    use super::*;
    use std::io::Write;

    fn tar(names: &[&str]) -> Vec<u8> {
        let mut builder = tar::Builder::new(vec![]);
        for name in names {
            let mut header = tar::Header::new_ustar();
            // Set directly, as set_path does not allow all of the names.
            header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_size(name.len() as u64);
            header.set_cksum();
            builder.append(&header, name.as_bytes()).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn names(files: &Files) -> Vec<&str> {
        files.keys().map(|name| name.as_str()).collect()
    }

    #[test]
    fn test_tar() {
        let tar = tar(&["rules/b.rules", "/a.rules", "./c/./d", "../e", "f/../../g"]);
        let files = extract(&tar).unwrap().unwrap();
        assert_eq!(names(&files), ["a.rules", "c/d", "rules/b.rules"]);
        assert_eq!(files["rules/b.rules"], b"rules/b.rules");

        let mut encoder = flate2::write::GzEncoder::new(vec![], Default::default());
        encoder.write_all(&tar).unwrap();
        let gz = encoder.finish().unwrap();
        assert_eq!(extract(&gz).unwrap().unwrap(), files);
        assert!(extract(&gz[..gz.len() / 2]).is_err());

        let mut encoder = bzip2::write::BzEncoder::new(vec![], Default::default());
        encoder.write_all(&tar).unwrap();
        let bz2 = encoder.finish().unwrap();
        assert_eq!(extract(&bz2).unwrap().unwrap(), files);
        assert!(extract(&bz2[..bz2.len() / 2]).is_err());

        let mut xz = vec![];
        lzma_rs::xz_compress(&mut &tar[..], &mut xz).unwrap();
        assert_eq!(extract(&xz).unwrap().unwrap(), files);
        assert!(extract(&xz[..xz.len() / 2]).is_err());
    }

    #[test]
    fn test_zip() {
        let mut out = vec![];
        let mut archive = rawzip::ZipArchiveWriter::new(&mut out);
        for (name, method) in [
            ("rules/a.rules", rawzip::CompressionMethod::DEFLATE),
            ("b.rules", rawzip::CompressionMethod::STORE),
        ] {
            let (mut entry, config) = archive
                .new_file(name)
                .compression_method(method)
                .start()
                .unwrap();
            let contents = name.as_bytes();
            let descriptor = if method == rawzip::CompressionMethod::DEFLATE {
                let encoder = flate2::write::DeflateEncoder::new(&mut entry, Default::default());
                let mut writer = config.wrap(encoder);
                writer.write_all(contents).unwrap();
                let (encoder, descriptor) = writer.finish().unwrap();
                encoder.finish().unwrap();
                descriptor
            } else {
                let mut writer = config.wrap(&mut entry);
                writer.write_all(contents).unwrap();
                writer.finish().unwrap().1
            };
            entry.finish(descriptor).unwrap();
        }
        archive.finish().unwrap();
        let files = extract(&out).unwrap().unwrap();
        assert_eq!(names(&files), ["b.rules", "rules/a.rules"]);
        assert_eq!(files["rules/a.rules"], b"rules/a.rules");
        assert_eq!(files["b.rules"], b"b.rules");
        assert!(extract(&out[..out.len() / 2]).is_err());
    }

    #[test]
    fn test_not_an_archive() {
        assert_eq!(extract(b""), Ok(None));
        let rules = b"alert ip any any -> any any (sid:1;)\n".repeat(100);
        assert_eq!(extract(&rules), Ok(None));
        assert_eq!(extract(&[0; 1024]), Ok(None));
    }

    #[test]
    fn test_normalize() {
        assert_eq!(normalize("a/./b//../c").as_deref(), Some("a/c"));
        assert_eq!(normalize("a/.."), Some(String::new()));
        assert_eq!(normalize("a/../../b"), None);
        assert_eq!(normalize("/a"), None);
    }
}

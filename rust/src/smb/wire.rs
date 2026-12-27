/* Copyright (C) 2017-2026 Open Information Security Foundation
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

/// "The FILETIME structure is a 64-bit value that represents the number of
/// 100-nanosecond intervals that have elapsed since January 1, 1601,
/// Coordinated Universal Time (UTC)."
#[derive(Eq, PartialEq, Debug, Clone)]
pub struct SMBFiletime {
    ts: u64,
}

impl SMBFiletime {
    pub fn new(raw: u64) -> Self {
        Self { ts: raw }
    }

    /// inspired by Bro, convert FILETIME to secs since unix epoch
    pub fn as_unix(&self) -> u32 {
        if self.ts > 116_444_736_000_000_000_u64 {
            let ts = self.ts / 10000000 - 11644473600;
            ts as u32
        } else {
            0
        }
    }
}

pub const SMB_SRV_ERROR: u16 = 1;
pub const SMB_SRV_BADPW: u16 = 2;
pub const SMB_SRV_BADTYPE: u16 = 3;
pub const SMB_SRV_ACCESS: u16 = 4;
pub const SMB_SRV_BADUID: u16 = 91;

pub fn smb_srv_error_string(c: u16) -> String {
    match c {
        SMB_SRV_ERROR => "SRV_ERROR",
        SMB_SRV_BADPW => "SRV_BADPW",
        SMB_SRV_BADTYPE => "SRV_BADTYPE",
        SMB_SRV_ACCESS => "SRV_ACCESS",
        SMB_SRV_BADUID => "SRV_BADUID",
        _ => {
            return (c).to_string();
        }
    }
    .to_string()
}

pub const SMB_DOS_SUCCESS: u16 = 0;
pub const SMB_DOS_BAD_FUNC: u16 = 1;
pub const SMB_DOS_BAD_FILE: u16 = 2;
pub const SMB_DOS_BAD_PATH: u16 = 3;
pub const SMB_DOS_TOO_MANY_OPEN_FILES: u16 = 4;
pub const SMB_DOS_ACCESS_DENIED: u16 = 5;

pub fn smb_dos_error_string(c: u16) -> String {
    match c {
        SMB_DOS_SUCCESS => "DOS_SUCCESS",
        SMB_DOS_BAD_FUNC => "DOS_BAD_FUNC",
        SMB_DOS_BAD_FILE => "DOS_BAD_FILE",
        SMB_DOS_BAD_PATH => "DOS_BAD_PATH",
        SMB_DOS_TOO_MANY_OPEN_FILES => "DOS_TOO_MANY_OPEN_FILES",
        SMB_DOS_ACCESS_DENIED => "DOS_ACCESS_DENIED",
        _ => {
            return (c).to_string();
        }
    }
    .to_string()
}

pub fn guid_to_string(guid: &[u8]) -> String {
    if guid.len() == 16 {
        let output = format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                guid[3],  guid[2],  guid[1],  guid[0],
                guid[5],  guid[4],  guid[7],  guid[6],
                guid[9],  guid[8],  guid[11], guid[10],
                guid[15], guid[14], guid[13], guid[12]);
        output
    } else {
        "".to_string()
    }
}

/// Identify named pipes whose payloads are handled by the SMB DCE/RPC parser.
pub fn pipe_service(name: &[u8]) -> (&'static str, bool) {
    let name = if name.len() > 1 { name.strip_prefix(b"\\").unwrap_or(name) } else { name };
    match std::str::from_utf8(name) {
        Ok("PSEXESVC") => ("PSEXESVC", false),
        Ok("svcctl") => ("svcctl", true),
        Ok("srvsvc") => ("srvsvc", true),
        Ok("atsvc") => ("atsvc", true),
        Ok("lsarpc") => ("lsarpc", true),
        Ok("samr") => ("samr", true),
        Ok("spoolss") => ("spoolss", true),
        Ok("winreg") => ("winreg", true),
        Ok("suricata::dcerpc") => ("unknown", true),
        Err(_) => ("MALFORMED", false),
        Ok(_) => ("UNKNOWN", false),
    }
}

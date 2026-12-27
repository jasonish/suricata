//! MIME retention limits shared by the SMTP decoder and the native engine.

pub(super) const MAX_BOUNDARY_LEN: usize = 254;
// Maximum number of headers stored per message section, besides the first
// of each header name the decoder reads, or the EVE email log reads
pub(super) const MAX_MIME_HEADERS: usize = 100;
/* Maximum number of URLs stored per message. Further URLs are dropped;
 * the max-urls event is raised once per message. */
pub(super) const MAX_MIME_URLS: usize = 1000;
/* Maximum number of open MIME boundaries and of attachment names kept per
 * message: a nested body pushes one boundary per Content-Type that only a
 * closing delimiter pops, and every named part adds one. */
pub(super) const MAX_MIME_BOUNDARIES: usize = 100;
pub(super) const MAX_MIME_ATTACHMENTS: usize = 100;

// The headers the decoder reads: their value is read in full up to
// MIME_PROCESSED_HEADER_VALUE_MIN, so that a boundary or a filename past the
// stored limit is still seen.
const MIME_TO_PROCESS_NAMES: [&[u8]; 3] = [
    b"content-type",
    b"content-transfer-encoding",
    b"content-disposition",
];

pub(super) fn mime_smtp_header_name_to_process(name: &[u8]) -> bool {
    MIME_TO_PROCESS_NAMES
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
}

// The names the EVE email log reads, from email_fields[] in
// src/output-json-email-common.c plus the from/to/cc it opens with.
const MIME_EMAIL_NAMES: [&[u8]; 19] = [
    b"from",
    b"to",
    b"cc",
    b"reply-to",
    b"bcc",
    b"message-id",
    b"subject",
    b"x-mailer",
    b"user-agent",
    b"received",
    b"x-originating-ip",
    b"in-reply-to",
    b"references",
    b"importance",
    b"priority",
    b"sensitivity",
    b"organization",
    b"content-md5",
    b"date",
];

// The names kept past the per-section cap: the ones the decoder reads and the
// ones the email keywords and log fields read.
pub(super) fn retained_header_slot(name: &[u8]) -> Option<usize> {
    MIME_TO_PROCESS_NAMES.iter().chain(MIME_EMAIL_NAMES.iter())
        .position(|n| name.eq_ignore_ascii_case(n))
}

pub(super) const MIME_PROCESSED_HEADER_VALUE_MIN: usize = 64 * 1024;

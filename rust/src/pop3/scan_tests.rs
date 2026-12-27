/* Copyright (C) 2025-2026 Open Information Security Foundation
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

// The second call changes bytes the first call already searched so
// they hold a marker. Only a search that restarts from the beginning
// finds it.
#[test]
fn test_multiline_eom_search_resumes() {
    let mut state = POP3State::new();
    assert!(state
        .find_end_of_multiline(b"+OK\r\nabc1 100\r\n")
        .is_none());
    let more = b"+OK\r\n.\r\n1 100\r\n2 200";
    assert!(state.find_end_of_multiline(more).is_none());
    assert_eq!(state.eom_search_offset, more.len());
}

// The marker arrives split across two calls: "." in the first.
#[test]
fn test_multiline_eom_split_after_dot() {
    let mut state = POP3State::new();
    assert!(state.find_end_of_multiline(b"+OK\r\n1 100\r\n.").is_none());
    assert_eq!(
        state.find_end_of_multiline(b"+OK\r\n1 100\r\n.\r\nrest"),
        Some(&b"rest"[..])
    );
    assert_eq!(state.eom_search_offset, 0);
}

// The marker arrives split across two calls: ".\r" in the first.
#[test]
fn test_multiline_eom_split_after_cr() {
    let mut state = POP3State::new();
    assert!(state
        .find_end_of_multiline(b"+OK\r\n1 100\r\n.\r")
        .is_none());
    assert_eq!(
        state.find_end_of_multiline(b"+OK\r\n1 100\r\n.\r\nrest"),
        Some(&b"rest"[..])
    );
    assert_eq!(state.eom_search_offset, 0);
}

// The offset advances over several calls before the marker arrives.
#[test]
fn test_multiline_eom_search_three_calls() {
    let mut state = POP3State::new();
    let first = b"+OK\r\n1 100\r\n";
    assert!(state.find_end_of_multiline(first).is_none());
    assert_eq!(state.eom_search_offset, first.len());
    let second = b"+OK\r\n1 100\r\n2 200\r\n";
    assert!(state.find_end_of_multiline(second).is_none());
    assert_eq!(state.eom_search_offset, second.len());
    assert_eq!(
        state.find_end_of_multiline(b"+OK\r\n1 100\r\n2 200\r\n.\r\nrest"),
        Some(&b"rest"[..])
    );
    assert_eq!(state.eom_search_offset, 0);
}

// The whole marker arrives at the start of the next call's new data.
#[test]
fn test_multiline_eom_at_start_of_new_data() {
    let mut state = POP3State::new();
    assert!(state.find_end_of_multiline(b"+OK\r\n1 100\r\n").is_none());
    assert_eq!(
        state.find_end_of_multiline(b"+OK\r\n1 100\r\n.\r\n"),
        Some(&b""[..])
    );
}

// When fewer than 2 bytes were searched, the next search starts at 0.
#[test]
fn test_multiline_eom_short_input() {
    let mut state = POP3State::new();
    assert!(state.find_end_of_multiline(b"").is_none());
    assert_eq!(state.eom_search_offset, 0);
    assert!(state.find_end_of_multiline(b".").is_none());
    assert_eq!(state.eom_search_offset, 1);
    assert_eq!(state.find_end_of_multiline(b".\r\n"), Some(&b""[..]));
}

// The marker arrives one byte per call: ".", then "\r", then "\n".
#[test]
fn test_multiline_eom_split_three_calls() {
    let mut state = POP3State::new();
    assert!(state.find_end_of_multiline(b"+OK\r\n1 100\r\n.").is_none());
    assert!(state
        .find_end_of_multiline(b"+OK\r\n1 100\r\n.\r")
        .is_none());
    assert_eq!(
        state.find_end_of_multiline(b"+OK\r\n1 100\r\n.\r\nrest"),
        Some(&b"rest"[..])
    );
    assert_eq!(state.eom_search_offset, 0);
}

// An input shorter than the stored offset must not slice past its end.
// The parser only passes one in if a reset of the offset is missed.
#[test]
fn test_multiline_eom_input_shorter_than_offset() {
    let mut state = POP3State::new();
    assert!(state
        .find_end_of_multiline(b"+OK\r\n1 100\r\n2 200\r\n3 300")
        .is_none());
    let short = b"+OK\r\n1";
    assert!(state.find_end_of_multiline(short).is_none());
    assert_eq!(state.eom_search_offset, short.len());
}

// The second call removes the status line's CRLF. A resumed call must
// not parse the status line again, so it waits for the marker instead
// of failing on the line.
// After a response gap the next input is a different, shorter
// response. The search must start at its beginning.
#[test]
fn test_multiline_eom_search_reset_on_gap() {
    let mut state = POP3State::new();
    assert!(state
        .find_end_of_multiline(b"+OK\r\n1 100\r\n2 200\r\n3 300")
        .is_none());
    state.on_response_gap();
    assert_eq!(state.find_end_of_multiline(b"+OK\r\n.\r\n"), Some(&b""[..]));
}

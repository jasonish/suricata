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

pub fn parse_response_line(input: &str) -> Option<(&str, &str)> {
    // Split the input on the first \r\n to get the response line
    let response_line = input.split("\r\n").next().unwrap_or("").trim_end();

    if response_line.is_empty() {
        return None;
    }

    let is_code = |s: &str| s.len() == 3 && s.chars().all(|c| c.is_ascii_digit());

    /* A response may carry no message at all ("221 \r\n"); the trim_end above
     * then leaves a bare code with no separator left to split on. */
    let response_contains_only_code = is_code(response_line);

    let (code_str, response_str) = if response_contains_only_code {
        (response_line, "")
    } else {
        // Try to split off the 3-digit FTP status code
        match response_line.split_once(' ') {
            Some((prefix, rest)) if is_code(prefix) => (prefix, rest),
            _ => ("", response_line),
        }
    };

    Some((code_str, response_str))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_response() {
        let input = "220 Welcome to FTP\r\n";
        let (code_str, response_str) = parse_response_line(input).unwrap();

        assert_eq!(code_str, "220");
        assert_eq!(response_str, "Welcome to FTP");
        assert_eq!(response_str.len(), "Welcome to FTP".len());
    }

    #[test]
    fn test_parse_response_without_code() {
        let input = "Some random text\r\n";
        let (code_str, response_str) = parse_response_line(input).unwrap();

        assert_eq!(code_str, "");

        assert_eq!(response_str, "Some random text");
        assert_eq!(response_str.len(), "Some random text".len());
    }

    #[test]
    fn test_parse_response_with_extra_whitespace() {
        let input = "331  Password required  \r\n";
        let (code_str, response_str) = parse_response_line(input).unwrap();

        assert_eq!(code_str, "331");
        assert_eq!(response_str, " Password required");
        assert_eq!(response_str.len(), " Password required".len());
    }

    #[test]
    fn test_parse_response_with_trailing_newlines() {
        let input = "220 Hello FTP Server\n";
        let (code_str, response_str) = parse_response_line(input).unwrap();

        assert_eq!(code_str, "220");
        assert_eq!(response_str, "Hello FTP Server");
        assert_eq!(response_str.len(), "Hello FTP Server".len());
    }

    #[test]
    fn test_parse_empty_input() {
        let input = "";
        assert!(parse_response_line(input).is_none());
    }

    #[test]
    fn test_parse_only_newline() {
        let input = "\n";
        assert!(parse_response_line(input).is_none());
    }

    #[test]
    fn test_parse_malformed_code() {
        let input = "99 Incorrect code\r\n";
        let (code_str, response_str) = parse_response_line(input).unwrap();

        assert_eq!(code_str, "");
        assert_eq!(response_str, "99 Incorrect code");
        assert_eq!(response_str.len(), "99 Incorrect code".len());
    }

    #[test]
    fn test_parse_non_ascii_characters() {
        let input = "500 '🌍 ABOR': unknown command\r\n";
        let (code_str, response_str) = parse_response_line(input).unwrap();

        assert_eq!(code_str, "500");

        assert_eq!(response_str, "'🌍 ABOR': unknown command");
        assert_eq!(response_str.len(), "'🌍 ABOR': unknown command".len());
    }
}

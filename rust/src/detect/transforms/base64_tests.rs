/* Copyright (C) 2024 Open Information Security Foundation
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

#[test]
fn test_parser_invalid() {
    assert!(parse_transform_base64("bytes 4, offset 3933, mode unknown").is_err());
    assert!(parse_transform_base64("bytes 4, offset 70000, mode strict").is_err());
    assert!(parse_transform_base64("bytes 4, offset 3933, mode strict, mode rfc2045").is_err());
}

#[test]
fn test_parser_parse_partial_valid() {
    let (_, val) = parse_transform_base64("bytes 4").unwrap();
    assert_eq!(
        val,
        DetectTransformFromBase64Data {
            nbytes: 4,
            offset: 0,
            mode: TRANSFORM_FROM_BASE64_MODE_DEFAULT,
            flags: DETECT_TRANSFORM_BASE64_FLAG_NBYTES,
        }
    );

    let args = DetectTransformFromBase64Data {
        nbytes: 4,
        offset: 3933,
        mode: TRANSFORM_FROM_BASE64_MODE_DEFAULT,
        flags: DETECT_TRANSFORM_BASE64_FLAG_NBYTES | DETECT_TRANSFORM_BASE64_FLAG_OFFSET,
    };
    let (_, val) = parse_transform_base64("bytes 4, offset 3933").unwrap();
    assert_eq!(val, args);
    let (_, val) = parse_transform_base64("offset 3933, bytes 4").unwrap();
    assert_eq!(val, args);

    let (_, val) = parse_transform_base64("mode rfc2045").unwrap();
    assert_eq!(
        val,
        DetectTransformFromBase64Data {
            nbytes: 0,
            offset: 0,
            mode: SCBase64Mode::SCBase64ModeRFC2045,
            flags: DETECT_TRANSFORM_BASE64_FLAG_MODE,
        }
    );
}

#[test]
fn test_parser_parse_valid() {
    let (_, val) = parse_transform_base64("").unwrap();
    assert_eq!(
        val,
        DetectTransformFromBase64Data {
            mode: TRANSFORM_FROM_BASE64_MODE_DEFAULT,
            ..Default::default()
        }
    );

    let (_, val) = parse_transform_base64("bytes 4, offset 3933, mode strict").unwrap();
    assert_eq!(
        val,
        DetectTransformFromBase64Data {
            nbytes: 4,
            offset: 3933,
            mode: SCBase64Mode::SCBase64ModeStrict,
            flags: DETECT_TRANSFORM_BASE64_FLAG_NBYTES
                | DETECT_TRANSFORM_BASE64_FLAG_OFFSET
                | DETECT_TRANSFORM_BASE64_FLAG_MODE,
        }
    );

    let (_, val) = parse_transform_base64("bytes 4, offset 3933, mode rfc2045").unwrap();
    assert_eq!(
        val,
        DetectTransformFromBase64Data {
            nbytes: 4,
            offset: 3933,
            mode: SCBase64Mode::SCBase64ModeRFC2045,
            flags: DETECT_TRANSFORM_BASE64_FLAG_NBYTES
                | DETECT_TRANSFORM_BASE64_FLAG_OFFSET
                | DETECT_TRANSFORM_BASE64_FLAG_MODE,
        }
    );

    let (_, val) = parse_transform_base64("bytes 4, offset 3933, mode rfc4648").unwrap();
    assert_eq!(
        val,
        DetectTransformFromBase64Data {
            nbytes: 4,
            offset: 3933,
            mode: SCBase64Mode::SCBase64ModeRFC4648,
            flags: DETECT_TRANSFORM_BASE64_FLAG_NBYTES
                | DETECT_TRANSFORM_BASE64_FLAG_OFFSET
                | DETECT_TRANSFORM_BASE64_FLAG_MODE,
        }
    );

    assert!(parse_transform_base64("bytes 4, offset var, mode rfc4648").is_err());
    assert!(parse_transform_base64("bytes var, offset 3933, mode rfc4648").is_err());
}

#[test]
fn test_base64_transform() {
    /* Simple success case -- check buffer */
    test_base64_sample("", b"VGhpcyBpcyBTdXJpY2F0YQ==", b"This is Suricata");
    /* Simple success case with RFC2045 -- check buffer */
    test_base64_sample("mode rfc2045", b"Zm 9v Ym Fy", b"foobar");
    /* Decode failure case -- ensure no change to buffer */
    test_base64_sample("mode strict", b"This is Suricata\n", b"This is Suricata\n");
    /* bytes > len so --> no transform */
    test_base64_sample(
        "bytes 25",
        b"VGhpcyBpcyBTdXJpY2F0YQ==",
        b"VGhpcyBpcyBTdXJpY2F0YQ==",
    );
    /* offset > len so --> no transform */
    test_base64_sample(
        "offset 25",
        b"VGhpcyBpcyBTdXJpY2F0YQ==",
        b"VGhpcyBpcyBTdXJpY2F0YQ==",
    );
    /* partial transform */
    test_base64_sample("bytes 12", b"VGhpcyBpcyBTdXJpY2F0YQ==", b"This is S");
    /* transform from non-zero offset */
    test_base64_sample("offset 4", b"VGhpcyBpcyBTdXJpY2F0YQ==", b"s is Suricata");
    /* partial decode */
    test_base64_sample(
        "mode rfc2045, bytes 15",
        b"SGVs bG8 gV29y bGQ=",
        b"Hello Wor",
    );
    /* input is not base64 encoded */
    test_base64_sample(
        "mode rfc2045",
        b"This is not base64-encoded",
        &[
            78, 24, 172, 138, 201, 232, 181, 182, 172, 123, 174, 30, 157, 202, 29,
        ],
    );
}

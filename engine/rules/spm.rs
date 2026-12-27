//! Literal content search shared by packet, stream and application buffers.
//! Return overlapping offsets. A relative condition may reject one match
//! and succeed immediately after it.

// Boyer-Moore-Horspool bad-character shifts. A shorter shift is
// conservative for literals longer than the table entry width.
pub(super) struct Shifts([u8; 256]);

impl Shifts {
    pub(super) fn new(needle: &[u8], nocase: bool) -> Option<Box<Self>> {
        let (&_, prefix) = needle.split_last()?;
        let cap = |n: usize| u8::try_from(n).unwrap_or(u8::MAX);
        let mut table = Box::new(Self([cap(needle.len()); 256]));
        for (i, &byte) in prefix.iter().enumerate() {
            let shift = cap(prefix.len() - i);
            table.0[usize::from(byte)] = shift;
            if nocase {
                table.0[usize::from(byte.to_ascii_lowercase())] = shift;
                table.0[usize::from(byte.to_ascii_uppercase())] = shift;
            }
        }
        Some(table)
    }

    fn find(&self, window: &[u8], needle: &[u8], nocase: bool) -> Option<usize> {
        let mut at = 0;
        while at <= window.len() - needle.len() {
            let candidate = &window[at..at + needle.len()];
            let hit = if nocase { candidate.eq_ignore_ascii_case(needle) } else { candidate == needle };
            if hit { return Some(at) }
            at += usize::from(self.0[usize::from(candidate[needle.len() - 1])]);
        }
        None
    }
}

pub(super) fn offsets<'a>(data: &'a [u8], needle: &'a [u8], nocase: bool) -> impl Iterator<Item = usize> + 'a {
    search(data, needle, nocase, None)
}

pub(super) fn search<'a>(data: &'a [u8], needle: &'a [u8], nocase: bool, shifts: Option<&'a Shifts>)
    -> impl Iterator<Item = usize> + 'a {
    let mut start = 0;
    let first = needle.first().copied().unwrap_or_default();
    std::iter::from_fn(move || {
        let window = data.get(start..)?;
        if needle.is_empty() || window.len() < needle.len() { return None }
        let offset = if let Some(shifts) = shifts {
            shifts.find(window, needle, nocase)?
        } else if nocase {
            let candidates = &window[..=window.len() - needle.len()];
            let hit = |&i: &usize| window[i..i + needle.len()].eq_ignore_ascii_case(needle);
            if first.is_ascii_alphabetic() {
                memchr::memchr2_iter(first.to_ascii_lowercase(), first.to_ascii_uppercase(), candidates).find(hit)?
            } else {
                memchr::memchr_iter(first, candidates).find(hit)?
            }
        } else {
            memchr::memmem::find(window, needle)?
        };
        let found = start + offset;
        start = found + 1;
        Some(found)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boyer_moore_matches_all_overlapping_offsets() {
        for data in [b"AAaAabBbABABaCa\x00\xff".as_slice(), &b"aBaaabAb".repeat(110)] {
            for len in [1, 2, 3, 5, 8, 255, 256, 290] {
                for needle in data.windows(len).take(16) {
                    for nocase in [true, false] {
                        let table = Shifts::new(needle, nocase).unwrap();
                        let actual = search(data, needle, nocase, Some(&table));
                        assert!(actual.eq(offsets(data, needle, nocase)), "{len}, {nocase}");
                    }
                }
            }
        }
    }

    #[test]
    fn overlapping_occurrences_and_ascii_only_folding() {
        assert_eq!(offsets(b"aaaa", b"aa", false).collect::<Vec<_>>(), [0, 1, 2]);
        assert_eq!(offsets(b"abABABa", b"AbA", true).collect::<Vec<_>>(), [0, 2, 4]);
        assert_eq!(offsets(b"\xfeA\xffa", b"\xffA", true).next(), Some(2));
        assert_eq!(offsets(b"\0A\0a", b"\0a", true).collect::<Vec<_>>(), [0, 2]);
    }
}

#[cfg(test)]
mod legacy;

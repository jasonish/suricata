//! A two-byte lookup for large literal sets. A hit only succeeds after
//! verifying the entire pattern. High collision rates fall back to AC.
use super::Matcher;

const NONE: u16 = u16::MAX;
const PAIRS: usize = 1 << 16;

struct Pattern {
    bytes: Box<[u8]>,
    offset: usize,
    next: u16,
}

pub(super) struct Pairs {
    heads: Vec<u16>,
    patterns: Vec<Pattern>,
    singles: Vec<u16>,
    mask: u16,
}

impl Pairs {
    pub(super) fn build(literals: &[&[u8]], nocase: bool) -> Option<Self> {
        // The bucket heads cost 128 KiB. Keep small groups on AC and
        // bound both the copied text and the number of probes.
        if !(128..=8192).contains(&literals.len()) { return None }
        let mut budget = 512 * 1024usize;
        for bytes in literals { budget = budget.checked_sub(bytes.len())?; }

        // Clear the ASCII case bit for lookup only. Punctuation and
        // non-ASCII collisions still require an exact comparison.
        let mask = if nocase { 0xdfdf } else { u16::MAX };
        let key = |p: &[u8]| (u16::from_le_bytes([p[0], p[1]]) & mask) as usize;
        let mut counts = vec![0u32; PAIRS];
        for literal in literals {
            for pair in literal.windows(2) { counts[key(pair)] += 1; }
        }
        let mut heads = vec![NONE; PAIRS];
        let mut patterns = Vec::with_capacity(literals.len());
        let mut singles = Vec::new();
        for (id, &bytes) in literals.iter().enumerate() {
            let (offset, next) = if bytes.len() == 1 {
                if singles.len() == 16 { return None }
                singles.push(id as u16);
                (0, NONE)
            } else {
                // Prefer rare pairs and spread common prefixes across
                // different buckets. Each pattern occupies one slot.
                let (offset, pair) = bytes.windows(2).enumerate()
                    .min_by_key(|(_, p)| counts[key(p)])?;
                let bucket = key(pair);
                counts[bucket] += PAIRS as u32;
                (offset, std::mem::replace(&mut heads[bucket], id as u16))
            };
            patterns.push(Pattern { bytes: bytes.into(), offset, next });
        }
        Some(Self { heads, patterns, singles, mask })
    }

    pub(super) fn search(&self, matcher: &Matcher, data: &[u8], scratch: &mut [u64]) -> bool {
        let nocase = self.mask != u16::MAX;
        for &id in &self.singles {
            let byte = self.patterns[id as usize].bytes[0];
            let found = if nocase {
                memchr::memchr2(byte.to_ascii_lowercase(), byte.to_ascii_uppercase(), data)
            } else { memchr::memchr(byte, data) };
            if found.is_some() { matcher.mark(id as usize, scratch); }
        }
        // Charge both bucket traversals and comparison lengths. The AC
        // retry can keep the hits already confirmed in this same buffer.
        let mut budget = data.len().saturating_mul(2).saturating_add(128);
        for (pos, pair) in data.windows(2).enumerate() {
            let key = u16::from_le_bytes([pair[0], pair[1]]) & self.mask;
            let mut link = self.heads[key as usize];
            while link != NONE {
                if budget == 0 { return false }
                budget -= 1;
                let id = link as usize;
                let pattern = &self.patterns[id];
                link = pattern.next;
                if matcher.marked(id, scratch) { continue }
                let Some(start) = pos.checked_sub(pattern.offset) else { continue };
                let Some(bytes) = data.get(start..start + pattern.bytes.len()) else { continue };
                budget = budget.saturating_sub(bytes.len() / 8);
                let hit = if nocase { bytes.eq_ignore_ascii_case(&pattern.bytes) }
                    else { bytes == pattern.bytes.as_ref() };
                if hit { matcher.mark(id, scratch); }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::MultiPattern;

    fn build(literals: &[Vec<u8>], nocase: bool, algorithm: MultiPattern) -> Vec<Matcher> {
        let mut sets = [Vec::new(), Vec::new()];
        sets[usize::from(nocase)] = literals.iter().enumerate()
            .map(|(id, bytes)| (bytes.as_slice(), id)).collect();
        Matcher::build(sets, algorithm).unwrap()
    }

    fn ranks(matchers: &[Matcher], data: &[u8], count: usize) -> Vec<usize> {
        let mut words = vec![0; count.div_ceil(64)];
        assert!(Matcher::search(matchers, data, &mut words));
        (0..count).filter(|&i| words[i / 64] & (1 << (i % 64)) != 0).collect()
    }

    #[test]
    fn shared_literals_singles_and_case_collisions_match_ac() {
        let mut literals = (0..350).map(|n| format!("name-{n:04}.example").into_bytes())
            .collect::<Vec<_>>();
        for s in [b"A".as_slice(), b"a", b"\0", b"[x", b"{x", b"\xe0X", b"\xc0X",
                  b"ab", b"aba", b"bab", b"aba", b"name-0001.example"] {
            literals.push(s.to_vec());
        }
        let data = b"ababa\0\xe0x\xc0X[X NAME-0319.example name-0001.example name-0333.example";
        for nocase in [false, true] {
            let auto = build(&literals, nocase, MultiPattern::Auto);
            let ac = build(&literals, nocase, MultiPattern::Ac);
            assert!(auto[0].pairs.is_some() && ac[0].pairs.is_none());
            for start in 0..data.len() {
                for window in [&data[..start], &data[start..]] {
                    let want = literals.iter().enumerate().filter_map(|(rank, literal)|
                        window.windows(literal.len()).any(|w| if nocase {
                            w.eq_ignore_ascii_case(literal)
                        } else { w == literal }).then_some(rank)).collect::<Vec<_>>();
                    assert_eq!(ranks(&auto, window, literals.len()), want);
                    assert_eq!(ranks(&ac, window, literals.len()), want);
                }
            }
        }
    }

    #[test]
    fn dense_buckets_retry_on_ac_and_preserve_later_matches() {
        let mut literals = (0..256).map(|id| (0..8)
            .map(|i| if id & (1 << i) == 0 { b'a' } else { b'b' })
            .collect::<Vec<_>>()).collect::<Vec<_>>();
        literals.push(b"later".to_vec());
        let auto = build(&literals, false, MultiPattern::Auto);
        let matcher = &auto[0];
        let data = [vec![b'a'; 128], b"later".to_vec()].concat();
        let mut words = vec![0; literals.len().div_ceil(64)];
        assert!(!matcher.pairs.as_ref().unwrap().search(matcher, &data, &mut words));
        assert_eq!(ranks(&auto, &data, literals.len()), [0, 256]);
    }

    #[test]
    fn skip_small_or_oversized_tables() {
        assert!(Pairs::build(&[b"short".as_slice(); 127], false).is_none());
        assert!(Pairs::build(&[b"x".as_slice(); 256], true).is_none());
        assert!(Pairs::build(&[[0; 2049].as_slice(); 256], false).is_none());
        assert!(Pairs::build(&[b"test".as_slice(); 8193], false).is_none());
    }
}

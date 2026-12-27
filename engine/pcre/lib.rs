//! Bounded PCRE2 matching over borrowed packet and transaction buffers.
//!
//! The compiled expression and its limits are shared across workers. Mutable
//! match data belongs to an individual search, including recursive inspection.
#![deny(unsafe_op_in_unsafe_fn)]

use pcre2_sys::*;
use std::{io, ptr::{self, NonNull}, sync::Arc};

/// Whether the linked PCRE2 library has a JIT compiler for this target.
/// Individual patterns can still fall back to the interpreter.
pub fn jit_available() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let mut enabled: u32 = 0;
        // SAFETY: PCRE2_CONFIG_JIT writes one uint32_t on success.
        let rc = unsafe { pcre2_config_8(PCRE2_CONFIG_JIT, ptr::from_mut(&mut enabled).cast()) };
        rc == 0 && enabled != 0
    })
}

/// Capture variables in a detection rule, excluding the whole match.
pub const CAPTURE_MAX: usize = 8;

#[derive(Clone, Copy)]
pub struct Limits {
    pub steps: u32,
    pub depth: u32,
}

impl Default for Limits {
    fn default() -> Self { Self { steps: 3500, depth: 1500 } }
}

struct Code(NonNull<pcre2_code_8>);
struct Context(NonNull<pcre2_match_context_8>);
struct Scratch(NonNull<pcre2_match_data_8>);

impl Drop for Code {
    fn drop(&mut self) {
        // SAFETY: This handle uniquely owns the allocation returned by compile.
        unsafe { pcre2_code_free_8(self.0.as_ptr()) }
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: No search outlives the context it borrows.
        unsafe { pcre2_match_context_free_8(self.0.as_ptr()) }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // SAFETY: The return value from match_data_create is owned by this search.
        unsafe { pcre2_match_data_free_8(self.0.as_ptr()) }
    }
}

struct Compiled {
    code: Code,
    context: Context,
    names: Vec<Option<String>>,
    cluster: bool,
}

// SAFETY: PCRE2 allows concurrent searches with immutable compiled code and
// match context. All configuration is finished before publishing the Arc.
// No custom allocator, callout, JIT stack or mutable match data is shared.
unsafe impl Send for Compiled {}
unsafe impl Sync for Compiled {}

#[derive(Clone)]
pub struct Regex(Arc<Compiled>);

impl Code {
    fn compile(expr: &str, mut options: u32) -> io::Result<Self> {
        let (mut error, mut offset) = (0, 0);
        loop {
            // SAFETY: The pattern has the specified byte length. Error outputs
            // are writable and the default compile context is requested.
            let compiled = unsafe { pcre2_compile_8(expr.as_ptr(), expr.len(), options,
                &mut error, &mut offset, ptr::null_mut()) };
            if let Some(code) = NonNull::new(compiled) { return Ok(Self(code)) }
            // Retry with numbered captures if the expression references one.
            if error == PCRE2_ERROR_BAD_SUBPATTERN_REFERENCE as i32 && options & PCRE2_NO_AUTO_CAPTURE != 0 {
                options &= !PCRE2_NO_AUTO_CAPTURE;
                continue;
            }
            let mut buffer = [0; 256];
            // SAFETY: The library receives the capacity of this output array.
            let len = unsafe { pcre2_get_error_message_8(error, buffer.as_mut_ptr(), buffer.len()) };
            let message = String::from_utf8_lossy(&buffer[..len.max(0) as usize]);
            return Err(io::Error::new(io::ErrorKind::InvalidInput,
                format!("pcre2 compile failed at offset {offset}: {message}")));
        }
    }

    fn names(&self) -> io::Result<Vec<Option<String>>> {
        let mut count = 0u32;
        let mut named = 0u32;
        let mut width = 0u32;
        let mut table: *const u8 = ptr::null();
        let code = self.0.as_ptr();
        // SAFETY: PCRE2 specifies u32 outputs for counts and entry width,
        // and a borrowed byte pointer for the name table. The compiled code
        // stays alive and unmodified during this copy.
        let ok = unsafe {
            pcre2_pattern_info_8(code, PCRE2_INFO_CAPTURECOUNT, ptr::from_mut(&mut count).cast()) == 0 &&
            pcre2_pattern_info_8(code, PCRE2_INFO_NAMECOUNT, ptr::from_mut(&mut named).cast()) == 0 &&
            pcre2_pattern_info_8(code, PCRE2_INFO_NAMEENTRYSIZE, ptr::from_mut(&mut width).cast()) == 0 &&
            pcre2_pattern_info_8(code, PCRE2_INFO_NAMETABLE, ptr::from_mut(&mut table).cast()) == 0
        };
        if !ok { return Err(io::Error::other("pcre2 pattern info unavailable")) }
        let mut names = vec![None; count as usize + 1];
        if named > 0 {
            let size = (named as usize).checked_mul(width as usize)
                .filter(|&n| n <= isize::MAX as usize).ok_or_else(|| io::Error::other("invalid PCRE2 table size"))?;
            if table.is_null() || width < 3 { return Err(io::Error::other("invalid PCRE2 name table")) }
            for offset in (0..size).step_by(width as usize) {
                // SAFETY: Each fixed-width row starts with a big-endian group
                // number and a NUL-terminated name. Skip the unused padding.
                let (index, name) = unsafe {
                    let entry = table.add(offset);
                    (u16::from_be_bytes([*entry, *entry.add(1)]) as usize,
                        std::ffi::CStr::from_ptr(entry.add(2).cast()).to_bytes())
                };
                let slot = names.get_mut(index).ok_or_else(|| io::Error::other("invalid PCRE2 group index"))?;
                *slot = Some(String::from_utf8_lossy(name).into_owned());
            }
        }
        Ok(names)
    }
}

impl Regex {
    /// Compile the pattern after the rule parser has removed buffer selectors.
    /// Ordinary grouping parentheses only capture when the rule requests it.
    pub fn compile(expr: &str, flags: &str, captures: bool, limits: Limits) -> io::Result<Self> {
        let mut options = if captures { 0 } else { PCRE2_NO_AUTO_CAPTURE };
        for flag in flags.chars() {
            options |= match flag {
                'A' => PCRE2_ANCHORED, 'E' => PCRE2_DOLLAR_ENDONLY, 'G' => PCRE2_UNGREEDY,
                'i' => PCRE2_CASELESS, 'm' => PCRE2_MULTILINE, 's' => PCRE2_DOTALL,
                'x' => PCRE2_EXTENDED,
                _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unsupported PCRE2 flag")),
            };
        }
        let code = Code::compile(expr, options)?;
        let names = code.names()?;
        // The JIT has its own stack and may optimize away the initial
        // step. Preserve explicit zero limits with the interpreter.
        if limits.steps != 0 && limits.depth != 0 && jit_available() {
            // SAFETY: code is unique until the Arc is published. A failed
            // compile (including denied executable memory) leaves the
            // interpreter usable through the same pcre2_match entry point.
            unsafe { pcre2_jit_compile_8(code.0.as_ptr(), PCRE2_JIT_COMPLETE); }
        }
        // SAFETY: A null general context requests PCRE2's default allocator.
        let context = Context(NonNull::new(unsafe { pcre2_match_context_create_8(ptr::null_mut()) })
            .ok_or_else(|| io::Error::other("cannot allocate pcre2 match context"))?);
        // SAFETY: Context is exclusively owned and still under construction.
        unsafe {
            pcre2_set_match_limit_8(context.0.as_ptr(), limits.steps);
            pcre2_set_depth_limit_8(context.0.as_ptr(), limits.depth);
        }
        let mut bytes = expr.bytes();
        let cluster = std::iter::from_fn(|| {
            while bytes.next()? != b'\\' {}
            bytes.next()
        }).any(|b| b == b'X');
        Ok(Self(Arc::new(Compiled { code, context, names, cluster })))
    }

    pub fn captures_len(&self) -> usize { self.0.names.len() }
    pub fn capture_names(&self) -> impl Iterator<Item = Option<&str>> {
        self.0.names.iter().map(|n| n.as_deref())
    }
    pub fn has_unicode_cluster(&self) -> bool { self.0.cluster }

    pub fn captures_iter<'r, 'a>(&'r self, data: &'a [u8]) -> Search<'r, 'a> {
        // SAFETY: Use the default allocator with a fixed-size output vector.
        let scratch = NonNull::new(unsafe { pcre2_match_data_create_8((CAPTURE_MAX + 1) as u32,
            ptr::null_mut()) }).map(Scratch);
        Search { pattern: &self.0, data, scratch, start: Some(0), miss: false }
    }

    pub fn captures<'a>(&self, data: &'a [u8]) -> Option<Captures<'a>> {
        self.captures_iter(data).next()
    }

    pub fn is_match(&self, data: &[u8]) -> bool { self.captures(data).is_some() }

    /// A limit, allocation or encoding error must not satisfy a negated rule.
    pub fn is_miss(&self, data: &[u8]) -> bool {
        let mut search = self.captures_iter(data);
        search.next().is_none() && search.miss
    }

    pub fn find_iter<'r, 'a>(&'r self, data: &'a [u8]) -> impl Iterator<Item = Match<'a>> + 'r
    where 'a: 'r {
        self.captures_iter(data).filter_map(|m| m.get(0))
    }
}

#[derive(Clone, Copy)]
pub struct Match<'a> {
    bytes: &'a [u8],
    end: usize,
}

impl<'a> Match<'a> {
    pub fn as_bytes(self) -> &'a [u8] { self.bytes }
    pub fn end(self) -> usize { self.end }
    pub fn len(self) -> usize { self.bytes.len() }
    pub fn is_empty(self) -> bool { self.bytes.is_empty() }
}

pub struct Captures<'a>([Option<Match<'a>>; CAPTURE_MAX + 1]);

impl<'a> Captures<'a> {
    pub fn get(&self, index: usize) -> Option<Match<'a>> { self.0.get(index).copied().flatten() }
}

pub struct Search<'r, 'a> {
    pattern: &'r Compiled,
    data: &'a [u8],
    scratch: Option<Scratch>,
    start: Option<usize>,
    miss: bool,
}

impl<'a> Iterator for Search<'_, 'a> {
    type Item = Captures<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let start = self.start.take().filter(|&n| n <= self.data.len())?;
        let scratch = self.scratch.as_mut()?.0.as_ptr();
        // SAFETY: Code, context and the full subject are borrowed for this
        // search. Only this iterator can access the mutable scratch vector.
        let rc = unsafe { pcre2_match_8(self.pattern.code.0.as_ptr(), self.data.as_ptr(), self.data.len(),
            start, 0, scratch, self.pattern.context.0.as_ptr()) };
        if rc < 0 {
            self.miss = rc == PCRE2_ERROR_NOMATCH;
            return None;
        }
        // A zero return indicates success with a full output vector.
        let n = if rc == 0 { CAPTURE_MAX + 1 } else { rc as usize };
        // SAFETY: Only initialized offset pairs are read, before the next
        // call to PCRE2. An unset capture uses SIZE_MAX and fails slice.get.
        let offsets = unsafe { std::slice::from_raw_parts(pcre2_get_ovector_pointer_8(scratch), n * 2) };
        let mut result = Captures([None; CAPTURE_MAX + 1]);
        for (slot, pair) in result.0.iter_mut().zip(offsets.as_chunks::<2>().0) {
            *slot = self.data.get(pair[0]..pair[1]).map(|bytes| Match { bytes, end: pair[1] });
        }
        let whole = result.get(0)?;
        self.start = Some(whole.end() + usize::from(whole.is_empty()));
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(expr: &str, flags: &str) -> Regex {
        Regex::compile(expr, flags, false, Limits::default()).unwrap()
    }

    #[test]
    fn literal_nul_and_line_flags() {
        let r = compile("^foo\\x00.baR$", "ims");
        assert!(r.is_match(b"line\nFoo\0\nBAR\n"));
        assert!(compile("foo", "A").is_miss(b"xfoo"));
        assert!(compile("foo$", "E").is_miss(b"foo\n"));
        assert!(compile("foo .+ #ignore", "Gx").is_match(b"foo!"));
        assert!(Regex::compile("(", "", false, Limits::default()).is_err());
        assert!(Regex::compile("foo", "Z", false, Limits::default()).is_err());
    }

    #[test]
    fn optional_names_and_numeric_backreferences() {
        let r = compile(r"(?<pkt_a>a)?(b)(?<flow_z>c)", "");
        assert_eq!(r.capture_names().collect::<Vec<_>>(), [None, Some("pkt_a"), Some("flow_z")]);
        let groups = r.captures(b"abc").unwrap();
        assert_eq!(groups.get(2).unwrap().as_bytes(), b"c");
        assert!(r.captures(b"bc").unwrap().get(1).is_none());
        assert_eq!(groups.get(0).unwrap().as_bytes(), b"abc");
        assert!(compile(r"([a-z]{2})\1", "").is_match(b"abab"));
        assert!(compile("a(?=b)", "").is_match(b"ab"));
        let r = Regex::compile("(a)(b)(c)(d)(e)(f)(g)(h)(i)", "", true, Limits::default()).unwrap();
        assert_eq!(r.captures_len(), 10);
        let groups = r.captures(b"abcdefghi").unwrap();
        assert!(groups.get(9).is_none());
        assert_eq!(groups.get(8).unwrap().as_bytes(), b"h");
    }

    #[test]
    fn empty_match_progress_and_cluster_note() {
        assert_eq!(compile("", "").find_iter(b"xyz").map(|m| m.end()).collect::<Vec<_>>(), [0, 1, 2, 3]);
        assert!(compile(r"\X++h", "").has_unicode_cluster());
        assert!(!compile(r"\\X", "").has_unicode_cluster());
    }

    #[test]
    fn errors_are_neither_match_nor_negated_match() {
        let limits = Limits { steps: 0, ..Limits::default() };
        let pattern = Regex::compile("hello", "", false, limits).unwrap();
        assert!(!pattern.is_match(b"hello"));
        assert!(!pattern.is_miss(b"hello"));
        let invalid = compile("(*UTF).", "");
        assert!(!invalid.is_match(&[0xff]));
        assert!(!invalid.is_miss(&[0xff]));
    }

    #[test]
    fn per_expression_jit_opt_out_preserves_captures() {
        for expr in [r"(*NO_JIT)(?<id>[0-9]+)", r"(?<id>[0-9]+)"] {
            let p = compile(expr, "");
            let captures = p.captures(b"v37").unwrap();
            assert_eq!(captures.get(1).unwrap().as_bytes(), b"37");
            assert!(p.is_miss(b"v"));
        }
    }

    #[test]
    fn worker_searches_use_independent_offsets() {
        let pattern = compile("(?<pkt_value>[0-9]+)", "");
        std::thread::scope(|scope| {
            for data in [b"1.2".as_slice(), b"42.23", b"56.89", b"190.22"] {
                let p = pattern.clone();
                scope.spawn(move || {
                    let values = p.captures_iter(data).map(|m| m.get(1).unwrap().as_bytes()).collect::<Vec<_>>();
                    assert_eq!(values, data.split(|&b| b == b'.').collect::<Vec<_>>());
                });
            }
        });
    }
}

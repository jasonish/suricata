//! Flow dispatch (direction and stream selection) and per-packet tests.
use anyhow::{bail, ensure, Result};

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub(crate) struct Test {
    pub established: Option<bool>,
    pub stateless: bool,
    fragment: Option<bool>,
}

impl Test {
    pub fn required(self) -> bool {
        self.established.is_some() || self.stateless || self.fragment.is_some()
    }

    pub fn matches_reassembly(self, rebuilt: bool) -> bool {
        // The reference accepts "stateless,not_established", but counts
        // two required matches and can satisfy only one in its state test.
        !(self.stateless && self.established.is_some()) &&
            self.fragment.is_none_or(|required| required == rebuilt)
    }
}

#[derive(Default, Debug, Eq, PartialEq)]
pub(super) struct Options {
    pub reverse: Option<bool>,
    pub stream: Option<bool>,
    pub test: Test,
}

impl Options {
    pub fn parse(text: &str) -> Result<Self> {
        let mut result = Self::default();
        let test = &mut result.test;
        for (index, field) in text.split(',').enumerate() {
            ensure!(index < 3, "expected up to three flow options");
            let field = field.trim().to_ascii_lowercase();
            let (slot, value) = match field.as_str() {
                "to_client" | "from_server" => (&mut result.reverse, true),
                "to_server" | "from_client" => (&mut result.reverse, false),
                "only_stream" | "no_stream" => (&mut result.stream, field == "only_stream"),
                "only_frag" | "no_frag" => (&mut test.fragment, field == "only_frag"),
                "established" | "not_established" => (&mut test.established, field == "established"),
                "stateless" => {
                    ensure!(!test.stateless, "duplicate stateless option");
                    test.stateless = true;
                    continue;
                }
                _ => bail!("invalid flow option {field}"),
            };
            ensure!(slot.replace(value).is_none(), "duplicate or conflicting flow option {field}");
        }
        ensure!(!test.stateless || test.established != Some(true), "established conflicts with stateless");
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // DetectFlowTestParse* in src/detect-flow.c. A stream selector
    // changes the inspection buffer without adding a match condition.
    fn check(input: &str, expected: Options, count: usize) {
        let options = Options::parse(input).unwrap();
        assert_eq!(options, expected, "{input}");
        let test = options.test;
        assert_eq!(usize::from(options.reverse.is_some()) + usize::from(test.established.is_some()) +
            usize::from(test.stateless) + usize::from(test.fragment.is_some()), count);
    }

    const EMPTY: Test = Test { established: None, stateless: false, fragment: None };
    const EST: Test = Test { established: Some(true), ..EMPTY };
    const STATELESS: Test = Test { stateless: true, ..EMPTY };
    const CLIENT: Option<bool> = Some(true);
    const SERVER: Option<bool> = Some(false);

    macro_rules! valid {
        ($name:ident, $s:literal, $dir:expr, $test:expr, $stream:expr, $count:literal) => {
            #[test]
            fn $name() {
                check($s, Options { reverse: $dir, test: $test, stream: $stream }, $count);
            }
        };
    }

    macro_rules! invalid {
        ($name:ident, $($s:literal),+) => {
            #[test]
            fn $name() { $(assert!(Options::parse($s).is_err(), "{}", $s);)+ }
        };
    }

    #[test]
    fn parse01() { assert_eq!(Options::parse("established").unwrap().stream, None); }

    #[test]
    fn nocase01() { assert!(Options::parse("ESTABLISHED").is_ok()); }

    valid!(parse02, "established", None, EST, None, 1);
    valid!(parse03, "stateless", None, STATELESS, None, 1);
    valid!(parse04, "to_client", CLIENT, EMPTY, None, 1);
    valid!(parse05, "to_server", SERVER, EMPTY, None, 1);
    valid!(parse06, "from_server", CLIENT, EMPTY, None, 1);
    valid!(parse07, "from_client", SERVER, EMPTY, None, 1);
    valid!(parse08, "established,to_client", CLIENT, EST, None, 2);
    valid!(parse09, "to_client,stateless", CLIENT, STATELESS, None, 2);
    valid!(parse10, "from_server,stateless", CLIENT, STATELESS, None, 2);
    valid!(parse11, " from_server , stateless ", CLIENT, STATELESS, None, 2);
    valid!(nocase02, "ESTABLISHED", None, EST, None, 1);
    valid!(nocase03, "STATELESS", None, STATELESS, None, 1);
    valid!(nocase04, "TO_CLIENT", CLIENT, EMPTY, None, 1);
    valid!(nocase05, "TO_SERVER", SERVER, EMPTY, None, 1);
    valid!(nocase06, "FROM_SERVER", CLIENT, EMPTY, None, 1);
    valid!(nocase07, "FROM_CLIENT", SERVER, EMPTY, None, 1);
    valid!(nocase08, "ESTABLISHED,TO_CLIENT", CLIENT, EST, None, 2);
    valid!(nocase09, "TO_CLIENT,STATELESS", CLIENT, STATELESS, None, 2);
    valid!(nocase10, "FROM_SERVER,STATELESS", CLIENT, STATELESS, None, 2);
    valid!(nocase11, " FROM_SERVER , STATELESS ", CLIENT, STATELESS, None, 2);
    invalid!(parse12, "from_server:stateless");
    invalid!(parse13, "invalidoptiontest");
    invalid!(parse14, "");
    invalid!(parse15, "established,stateless");
    invalid!(parse16, "to_client,to_server");
    invalid!(parse17, "to_client,from_server");
    valid!(parse18, "from_server,established,only_stream", CLIENT, EST, Some(true), 2);
    valid!(nocase18, "FROM_SERVER,ESTABLISHED,ONLY_STREAM", CLIENT, EST, Some(true), 2);
    invalid!(parse19, "from_server,established,only_stream,a");
    valid!(parse20, "from_server,established,no_stream", CLIENT, EST, Some(false), 2);
    valid!(nocase20, "FROM_SERVER,ESTABLISHED,NO_STREAM", CLIENT, EST, Some(false), 2);
    invalid!(parse21, "from_server,a,no_stream");
    invalid!(parse22, "established,not_established", "not_established,established");
    valid!(not_established, "not_established", None, Test { established: Some(false), ..EMPTY }, None, 1);
    valid!(no_frag, "no_frag", None, Test { fragment: Some(false), ..EMPTY }, None, 1);
    valid!(only_frag, "only_frag", None, Test { fragment: Some(true), ..EMPTY }, None, 1);
    invalid!(fragment_conflict, "no_frag,only_frag");

    #[test]
    fn no_frag_match() {
        let test = Options::parse("no_frag").unwrap().test;
        assert!(test.required() && test.matches_reassembly(false));
        assert!(!test.matches_reassembly(true));
    }

    #[test]
    fn only_frag_match() {
        let test = Options::parse("only_frag").unwrap().test;
        assert!(test.required() && !test.matches_reassembly(false));
        assert!(test.matches_reassembly(true));
    }

    #[test]
    fn incompatible_states_never_match() {
        for fields in ["stateless,not_established", "not_established,stateless"] {
            let test = Options::parse(fields).unwrap().test;
            assert!(test.required());
            assert!(!test.matches_reassembly(true) && !test.matches_reassembly(false));
        }
    }
}

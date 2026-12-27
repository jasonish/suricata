//! Preserve mapping order, repeated keys, quoting of nulls and scalar
//! spelling. Suricata gives each consumer its own type conversion rules.
use anyhow::{bail, ensure, Context, Result};
use std::borrow::Cow;
use granit_parser::{Event, Parser, ScalarStyle, Span, StrInput};

#[derive(Debug)]
pub enum Value {
    Mapping(Vec<(String, Value)>),
    Sequence(Vec<Value>),
    Include(String),
    Scalar(Option<String>),
}

type Events<'a> = Parser<'a, StrInput<'a>>;

fn next<'a>(input: &mut Events<'a>) -> Result<(Event<'a>, Span)> {
    loop {
        let pair = input.next().context("unexpected end of YAML input")??;
        // The configuration loader handles scalar and container
        // events only. Aliases do not expand into configuration nodes.
        if !matches!(pair.0, Event::Anchor { .. } | Event::Alias { .. } |
                Event::UnresolvedAlias { .. }) { return Ok(pair) }
    }
}

fn read<'a>(input: &mut Events<'a>, first: Event<'a>, depth: u8) -> Result<Value> {
    ensure!(depth <= 128, "configuration nesting limit exceeded");
    match first {
        Event::MappingStart { .. } => {
            let mut items = Vec::new();
            loop {
                let (event, span) = next(input)?;
                let key = match event {
                    Event::MappingEnd { .. } => break,
                    Event::Scalar { value, .. } => value.into_owned(),
                    _ => bail!("expected scalar configuration key at {span:?}"),
                };
                let (value, _) = next(input)?;
                if matches!(value, Event::MappingEnd { .. }) {
                    items.push((key, Value::Scalar(None)));
                    break
                }
                items.push((key, read(input, value, depth + 1)?));
            }
            Ok(Value::Mapping(items))
        }
        Event::SequenceStart { .. } => {
            let mut items = Vec::new();
            loop {
                let (event, _) = next(input)?;
                if matches!(event, Event::SequenceEnd { .. }) { break }
                if matches!(&event, Event::Scalar { value, .. } if value.is_empty()) { continue }
                items.push(read(input, event, depth + 1)?);
            }
            Ok(Value::Sequence(items))
        }
        Event::Scalar { value, style, tag, .. } => {
            if tag.as_deref().is_some_and(|t| t.handle() == "!" && t.suffix() == "include") {
                return Ok(Value::Include(value.into_owned()))
            }
            let null = matches!(style, ScalarStyle::Plain { .. }) &&
                matches!(value.as_ref(), "" | "~" | "null" | "Null" | "NULL");
            Ok(Value::Scalar((!null).then(|| value.into_owned())))
        }
        _ => bail!("expected configuration value"),
    }
}

// Libyaml permits a second version directive to end the preceding
// document implicitly. A directive can only start in column one.
fn document_boundaries(text: &str) -> Cow<'_, str> {
    if !text.contains("\n%YAML") { return Cow::Borrowed(text) }
    let mut active = false;
    let mut result = String::new();
    for line in text.split_inclusive('\n') {
        if line.starts_with("%YAML") && active {
            result.push_str("...\n");
            active = false;
        }
        let marker = line.split_ascii_whitespace().next().unwrap_or("");
        if line.starts_with("---") && marker == "---" { active = true; }
        if line.starts_with("...") && marker == "..." { active = false; }
        result.push_str(line);
    }
    Cow::Owned(result)
}

/// File input requires a 1.1 directive on each document. Unit tests
/// also load short mapping fragments without a document header.
pub(crate) fn documents(text: &str, file: bool) -> Result<Vec<Value>> {
    let data = document_boundaries(text);
    let options = granit_parser::options! { emit_unresolved_aliases: true };
    let mut input = Parser::new_from_str_with_options(&data, options);
    let mut documents = Vec::new();
    loop {
        match next(&mut input)?.0 {
            Event::StreamStart { .. } => continue,
            Event::StreamEnd { .. } => return Ok(documents),
            Event::DocumentStart { version, .. } => {
                if file && version.is_none() {
                    bail!("Invalid configuration file. The configuration file must begin with the following two lines: %YAML 1.1 and ---")
                }
                ensure!(version.is_none_or(|v| (v.major, v.minor) == (1, 1)),
                    "Invalid YAML version. Must be 1.1");
            }
            _ => bail!("expected YAML document"),
        }
        let (first, _) = next(&mut input)?;
        documents.push(read(&mut input, first, 0)?);
        ensure!(matches!(next(&mut input)?.0, Event::DocumentEnd { .. }), "expected document end");
    }
}

//! Byte operations run on one inspection buffer. Variable slots are local
//! to a match attempt and are assigned before each use, including retries.
use crate::detect::{byte_math::*, ByteEndian};
use anyhow::{bail, ensure, Context, Result};

#[path = "byte_value.rs"]
mod value;

pub(super) const SLOTS: usize = 16;
#[derive(Clone, Default)]
pub(crate) struct Values {
    pub(super) calls: Vec<u32>,
    pub(super) slots: [u64; SLOTS],
    pub(super) little: bool,
    pub(super) written: u16,
    pub(crate) edits: Vec<crate::verdict::Edit>,
}

impl Values {
    pub(crate) fn write(&mut self, slot: usize, value: u64) {
        self.slots[slot] = value;
        self.written |= 1 << slot;
    }

    pub(crate) fn read(&self, slot: usize) -> Option<u64> {
        let value = self.slots.get(slot)?;
        (self.written & (1 << slot) != 0).then_some(*value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operand {
    Number(u64),
    Slot(usize),
}

impl Operand {
    fn parse(text: &str, names: &[String], keyword: &str) -> Result<Self> {
        if let Some(hex) = text.strip_prefix("0x") {
            return Ok(Self::Number(u64::from_str_radix(hex, 16)?));
        }
        if let Ok(n) = text.parse() { return Ok(Self::Number(n)) }
        let slot = names.iter().position(|v| v == text)
            .with_context(|| format!("Unknown byte_extract var seen in {keyword} - {text}"))?;
        Ok(Self::Slot(slot))
    }

    // byte_test uses base zero for the value and signed offset. The C
    // parser accepts a numeric prefix, including C integer suffixes.
    fn literal(text: &str) -> Result<u64> {
        value::extract(text.as_bytes(), 0, Some(0), false)
            .map(|(_, number)| number).map_err(|_| anyhow::anyhow!("invalid integer {text}"))
    }

    fn get(self, values: &Values) -> u64 {
        match self {
            Self::Number(n) => n,
            Self::Slot(slot) => values.slots[slot],
        }
    }
}

#[derive(Default)]
enum Origin { #[default] Cursor, Beginning, End }

#[derive(Default)]
struct Jump {
    origin: Origin,
    align: bool,
    multiplier: Option<u16>,
    post_offset: Option<i32>,
}

#[derive(Debug, PartialEq, Eq)]
enum Test { Equal, Less, Greater, AtMost, AtLeast, And, Xor }

enum Action {
    Asn1(crate::asn1::DetectAsn1Data),
    Available { negative: bool, rawbytes: bool },
    Extract(usize),
    Math(usize, ByteMathOperator, Operand),
    Jump(Jump),
    Test(Test, bool, Operand),
}

pub(super) struct Operation {
    action: Action,
    width: Operand,
    offset: Operand,
    backwards: bool,
    relative: bool,
    little: bool,
    pub dce: bool,
    base: Option<u32>,
    mask: Option<u64>,
    multiplier: Option<u16>,
    align: Option<u8>,
}

impl Operation {
    pub fn asn1(text: &str, max: Option<&String>) -> Result<Self> {
        let mut test = crate::asn1::DetectAsn1Data::parse(text).context("invalid asn1 options")?;
        if let Some(value) = max {
            test.max_frames = value.parse().context("invalid asn1-max-frames")?;
        }
        Ok(Self { relative: test.relative_offset.is_some(), action: Action::Asn1(test),
            width: Operand::Number(0), offset: Operand::Number(0), backwards: false,
            little: false, dce: false, base: None, mask: None, multiplier: None, align: None })
    }

    pub fn parse(keyword: &str, text: &str, names: &mut Vec<String>) -> Result<Self> {
        let mut fields = text.split(',').map(str::trim);
        let first = fields.next().unwrap_or_default();
        let mut next = || fields.next().context("missing byte argument");
        let mut op = Self { action: Action::Jump(Jump::default()), width: Operand::Number(0),
            offset: Operand::Number(0), backwards: false, relative: false, little: false, dce: false, base: None, mask: None,
            multiplier: None, align: None };
        if keyword == "byte_extract" {
            use crate::detect::byte_extract::*;
            let (_, parsed) = parse_byteextract(text)
                .map_err(|e| anyhow::anyhow!("invalid byte_extract {text}: {e:?}"))?;
            ensure!(parsed.flags & DETECT_BYTE_EXTRACT_FLAG_SLICE == 0, "byte_extract slice not yet supported");
            ensure!(names.len() < SLOTS, "too many byte variables");
            op.action = Action::Extract(names.len());
            op.width = Operand::Number(parsed.nbytes.into());
            op.offset = Operand::Number(parsed.offset.unsigned_abs().into());
            op.backwards = parsed.offset < 0;
            op.relative = parsed.flags & DETECT_BYTE_EXTRACT_FLAG_RELATIVE != 0;
            op.little = parsed.endian == ByteEndian::LittleEndian;
            op.dce = parsed.endian == ByteEndian::EndianDCE;
            if parsed.flags & DETECT_BYTE_EXTRACT_FLAG_STRING != 0 { op.base = Some(parsed.base as u32); }
            if parsed.flags & DETECT_BYTE_EXTRACT_FLAG_ALIGN != 0 { op.align = Some(parsed.align_value); }
            if parsed.flags & DETECT_BYTE_EXTRACT_FLAG_MULTIPLIER != 0 { op.multiplier = Some(parsed.multiplier_value); }
            ensure!(u64::from(parsed.nbytes) <= op.limit(), "invalid byte width");
            // Duplicate names have distinct slots. References use the first
            // definition in the inspection list.
            names.push(parsed.name.to_owned());
            return Ok(op);
        }
        if keyword == "byte_math" {
            let (_, parsed) = parse_bytemath(text).map_err(|e| anyhow::anyhow!("invalid byte_math {text}: {e:?}"))?;
            let operand = |name: Option<std::ffi::CString>, number| -> Result<Operand> {
                if let Some(name) = name {
                    let name = name.to_str()?;
                    let index = names.iter().position(|n| n == name)
                        .with_context(|| format!("unknown byte_ keyword var seen in byte_math - {name}"))?;
                    Ok(Operand::Slot(index))
                } else { Ok(Operand::Number(number)) }
            };
            op.width = operand(parsed.nbytes_str, parsed.nbytes.into())?;
            let rhs = operand(parsed.rvalue_str, parsed.rvalue.into())?;
            op.offset = Operand::Number(parsed.offset.unsigned_abs().into());
            op.backwards = parsed.offset < 0;
            op.relative = parsed.flags & DETECT_BYTEMATH_FLAG_RELATIVE != 0;
            op.little = parsed.endian == ByteEndian::LittleEndian;
            op.dce = parsed.endian == ByteEndian::EndianDCE;
            if parsed.flags & DETECT_BYTEMATH_FLAG_STRING != 0 { op.base = Some(parsed.base as u32); }
            if parsed.flags & DETECT_BYTEMATH_FLAG_BITMASK != 0 { op.mask = Some(parsed.bitmask_val.into()); }
            let name = parsed.result.to_str()?;
            ensure!(!name.is_empty() && names.len() < SLOTS && !names.iter().any(|v| v == name),
                "invalid byte_math variable");
            op.action = Action::Math(names.len(), parsed.oper, rhs);
            ensure!(!matches!(op.width, Operand::Number(n) if n == 0 || n > op.limit()),
                "invalid byte_math width");
            // The reference rejects DCE with any explicit or default base.
            ensure!(!op.dce, "incompatible dce byte_math options");
            names.push(name.into());
            return Ok(op);
        }
        if keyword == "isdataat" {
            let text = first.strip_prefix('!').unwrap_or(first);
            op.offset = if text.starts_with(|c: char| c.is_ascii_alphabetic()) {
                Operand::parse(text, names, keyword)?
            } else { Operand::Number(text.parse::<u16>()?.into()) };
            op.relative = match fields.next() {
                None => false,
                Some("relative") => true,
                _ => bail!("invalid isdataat modifier"),
            };
            let rawbytes = match fields.next() {
                None => false,
                Some("rawbytes") if op.relative => true,
                _ => bail!("invalid isdataat modifier"),
            };
            ensure!(fields.next().is_none(), "invalid isdataat modifier");
            op.action = Action::Available { negative: first.starts_with('!'), rawbytes };
            return Ok(op)
        } else {
            op.width = if first.starts_with(|c: char| c.is_ascii_alphabetic()) {
                Operand::parse(first, names, keyword)?
            } else {
                Operand::Number(first.parse::<u32>()?.into())
            };
            if keyword == "byte_test" {
                let cmp = next()?;
                let negative = cmp.starts_with('!');
                let test = match cmp.strip_prefix('!').unwrap_or(cmp).trim() {
                    "" if negative => Test::Equal,
                    "=" => Test::Equal,
                    "<" => Test::Less,
                    ">" => Test::Greater,
                    "<=" => Test::AtMost,
                    ">=" => Test::AtLeast,
                    "&" => Test::And,
                    "^" => Test::Xor,
                    _ => bail!("invalid byte_test operator"),
                };
                let text = next()?;
                let rhs = if text.starts_with(|c: char| c.is_ascii_alphabetic()) {
                    Operand::parse(text, names, keyword)?
                } else { Operand::Number(Operand::literal(text)?) };
                op.action = Action::Test(test, negative, rhs);
            }
            let offset = next()?;
            if offset.starts_with(|c: char| c.is_ascii_alphabetic()) {
                op.offset = Operand::parse(offset, names, keyword)?;
            } else {
                let signed = if keyword == "byte_jump" {
                    let n = offset.parse::<i32>()?;
                    ensure!(n.unsigned_abs() <= 65535, "invalid byte_jump offset");
                    n
                } else {
                    let (negative, magnitude) = offset.strip_prefix('-').map_or((false, offset), |s| (true, s));
                    let n = Operand::literal(magnitude)?;
                    ensure!(n <= i32::MAX as u64 + u64::from(negative), "invalid byte_test offset");
                    if negative { (n as i32).wrapping_neg() } else { n as i32 }
                };
                op.backwards = signed < 0;
                op.offset = Operand::Number(signed.unsigned_abs().into());
            }
        }
        let mut string = false;
        let mut endian = false;
        for field in fields {
            let normalized;
            let field = if keyword == "byte_jump" && field.bytes().any(|b| b.is_ascii_uppercase()) {
                normalized = field.to_ascii_lowercase();
                normalized.as_str()
            } else { field };
            match field {
                "relative" => op.relative = true,
                "string" => string = true,
                "little" | "big" => {
                    op.little = field == "little";
                    endian = true;
                }
                "dce" => op.dce = true,
                "dec" | "hex" | "oct" if op.base.is_none() =>
                    op.base = Some(match field { "hex" => 16, "oct" => 8, _ => 10 }),
                _ if field.starts_with("bitmask ") && matches!(keyword, "byte_test" | "byte_jump") && op.mask.is_none() => {
                    let n = Operand::literal(field[8..].trim())?;
                    ensure!(n <= u64::from(u32::MAX) && (n != 0 || keyword == "byte_test"), "Invalid bitmask value {field}");
                    op.mask = Some(n);
                }
                _ if keyword == "byte_jump" => {
                    let Action::Jump(jump) = &mut op.action else { unreachable!() };
                    match field {
                        "from_beginning" | "from_end" if matches!(jump.origin, Origin::Cursor) =>
                            jump.origin = if field == "from_end" { Origin::End } else { Origin::Beginning },
                        "align" if !jump.align => jump.align = true,
                        _ if field.starts_with("multiplier ") => {
                            let n = field[11..].trim().parse::<u16>()?;
                            ensure!(n > 0, "invalid byte_jump multiplier");
                            jump.multiplier = Some(n);
                        }
                        _ if field.starts_with("post_offset ") => {
                            let n = field[12..].trim().parse::<i32>()?;
                            ensure!(n.unsigned_abs() <= 65535, "invalid byte_jump post_offset");
                            jump.post_offset = Some(n);
                        }
                        _ => bail!("invalid byte_jump modifier {field}"),
                    }
                }
                _ => bail!("unsupported {keyword} modifier {field}"),
            }
        }
        ensure!(string || op.base.is_none(), "invalid byte format");
        if op.dce {
            ensure!(!string && !endian && !matches!(&op.action, Action::Jump(jump) if !matches!(jump.origin, Origin::Cursor)),
                "incompatible dce byte options");
        }
        if string { op.base.get_or_insert(0); }
        ensure!(!matches!(op.width, Operand::Number(n) if n > op.limit()), "invalid byte width");
        Ok(op)
    }

    pub fn name(&self) -> &'static str {
        match self.action {
            Action::Asn1(_) => "asn1",
            Action::Available { .. } => "isdataat",
            Action::Extract(_) => "byte_extract",
            Action::Math(..) => "byte_math",
            Action::Jump(_) => "byte_jump",
            Action::Test(..) => "byte_test",
        }
    }

    pub fn describe(&self) -> serde_json::Value {
        use serde_json::json;
        let name = self.name();
        let mut value = json!({"name":name});
        if !matches!(self.action, Action::Jump(_) | Action::Test(..)) { return value }
        let mut flags = Vec::new();
        if self.relative { flags.push("relative"); }
        if let Action::Jump(jump) = &self.action {
            if jump.align { flags.push("align"); }
            value[name]["multiplier"] = json!(jump.multiplier.unwrap_or(1));
            value[name]["post_offset"] = json!(jump.post_offset.unwrap_or(0));
        }
        if self.dce { flags.push("dce"); }
        if self.little { flags.push(if matches!(self.action, Action::Test(..)) { "little_endian" } else { "little" }); }
        if self.base.is_some() { flags.push("string"); }
        if let Operand::Number(n) = self.width { value[name]["nbytes"] = json!(n); }
        if let Operand::Number(n) = self.offset {
            value[name]["offset"] = if self.backwards { json!(-i128::from(n)) } else { json!(n) };
        }
        value[name]["base"] = json!(match self.base {
            Some(8) => "oct", Some(10) => "dec", Some(16) => "hex", _ => "unset",
        });
        value[name]["flags"] = json!(flags);
        value
    }

    // Static packet lists are private to their buffer. Dynamic app-layer
    // lists may export byte values to later operations in the transaction.
    pub fn check_slots(&self, names: &[String], widths: &[(bool, Option<u8>)]) -> Result<()> {
        let extra = match &self.action {
            Action::Test(_, _, operand) | Action::Math(_, _, operand) => Some(operand),
            _ => None,
        };
        for input in [&self.width, &self.offset].into_iter().chain(extra) {
            if let Operand::Slot(slot) = input {
                ensure!(widths[*slot].0, "Unknown byte_extract var seen in {} - {}", self.name(), names[*slot]);
            }
        }
        Ok(())
    }

    pub fn rawbytes(&self) -> bool {
        matches!(self.action, Action::Available { rawbytes: true, .. })
    }

    // Moving the cursor forward cannot make a fixed, positive
    // isdataat fit. A variable offset can change between attempts.
    pub fn final_miss(&self) -> bool {
        matches!(self.action, Action::Available { negative, .. } if !negative || !self.relative) &&
            matches!(self.offset, Operand::Number(_))
    }

    pub fn ends_with(&self) -> bool {
        self.relative && matches!(self.action, Action::Available { negative: true, .. }) && matches!(self.offset, Operand::Number(1))
    }

    pub fn relative(&self) -> bool { self.relative }

    pub fn advances(&self) -> bool {
        matches!(self.action, Action::Extract(_) | Action::Jump(_) | Action::Math(..))
    }

    pub fn needs_anchor(&self) -> bool {
        self.relative && matches!(self.action, Action::Math(..))
    }

    fn limit(&self) -> u64 {
        if matches!(self.action, Action::Math(..)) { return if self.base.is_some() { 10 } else { 4 } }
        match self.base { Some(10) => 20, Some(16) => 16, Some(0 | 8) => 23, _ => 8 }
    }

    // A transformed result (including a parsed number) has no implicit
    // byte width. Only a literal-width binary extraction can supply one.
    pub fn is_extract(&self) -> bool { matches!(self.action, Action::Extract(_)) }

    pub fn extracted_width(&self) -> Option<u8> {
        if self.base.is_some() || self.multiplier.is_some() || self.align.is_some() { return None }
        match (&self.action, self.width) {
            (Action::Extract(_), Operand::Number(n)) => u8::try_from(n).ok(),
            _ => None,
        }
    }

    pub fn apply(&self, data: &[u8], cursor: usize, values: &mut Values) -> Option<usize> {
        if let Action::Asn1(test) = &self.action {
            return test.matches(data, cursor).then_some(cursor)
        }
        let start = if self.relative { cursor } else { 0 };
        let offset = usize::try_from(self.offset.get(values)).ok()?;
        if let Action::Available { negative, .. } = self.action {
            let present = if self.relative { offset <= data.len().checked_sub(cursor)? } else { offset < data.len() };
            return (present != negative).then_some(cursor);
        }
        let width = self.width.get(values);
        // Zero-width binary extraction writes zero without advancing.
        // For text extraction a zero width scans the remaining digits.
        let variable = matches!(self.action, Action::Jump(_) | Action::Test(..) | Action::Extract(_));
        if data.is_empty() || (width == 0 && !variable) || width > self.limit() { return None }
        let from = if self.backwards { start.checked_sub(offset)? } else { start.checked_add(offset)? };
        if self.relative && matches!(self.action, Action::Test(..)) && from >= data.len() { return None }
        let little = self.little || (self.dce && values.little);
        let (consumed, mut value) = value::extract(data.get(from..)?, width as usize, self.base, little).ok()?;
        let end = from + consumed;
        if let Action::Math(_, operator, rhs) = self.action {
            use ByteMathOperator::*;
            let rhs = rhs.get(values);
            value = match operator {
                OperatorNone => return None,
                Addition => value.wrapping_add(rhs),
                Subtraction => value.wrapping_sub(rhs),
                Multiplication => value.wrapping_mul(rhs),
                Division => value.checked_div(rhs)?,
                LeftShift => if rhs < 64 { value << rhs } else { 0 },
                RightShift => if rhs < 64 { value >> rhs } else { 0 },
            };
        }
        if let Some(n) = self.multiplier { value = value.wrapping_mul(n.into()); }
        if let Some(n) = self.align {
            let mask = u64::from(n - 1);
            value = value.wrapping_add(mask) & !mask;
        }
        if let Some(mask) = self.mask { value = (value & mask).checked_shr(mask.trailing_zeros()).unwrap_or(0); }
        match &self.action {
            Action::Available { .. } | Action::Asn1(_) => unreachable!(),
            Action::Extract(slot) | Action::Math(slot, ..) => {
                values.write(*slot, value);
                Some(end)
            }
            Action::Jump(jump) => {
                let start = match jump.origin {
                    Origin::End => data.len(), Origin::Beginning => 0, Origin::Cursor => end,
                };
                let mut delta = value.wrapping_mul(jump.multiplier.unwrap_or(1).into());
                if jump.align { delta = delta.wrapping_add(3) & !3; }
                let delta = delta.wrapping_add_signed(jump.post_offset.unwrap_or(0).into());
                let pos = (start as i128 + i128::from(delta as i64)).max(0);
                usize::try_from(pos).ok().filter(|n| *n <= data.len())
            }
            Action::Test(test, negative, rhs) => {
                let rhs = rhs.get(values);
                let pass = match test {
                    Test::Equal => value == rhs,
                    Test::Less => value < rhs,
                    Test::Greater => value > rhs,
                    Test::AtMost => value <= rhs,
                    Test::AtLeast => value >= rhs,
                    Test::And => value & rhs != 0,
                    Test::Xor => value ^ rhs != 0,
                };
                (pass != *negative).then_some(cursor)
            }
        }
    }
}

#[cfg(test)]
#[path = "extract_tests.rs"]
mod legacy;

#[cfg(test)]
#[path = "byte_tests.rs"]
mod parser_tests;

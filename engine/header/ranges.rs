//! Compile signature header groups once. Addresses have independent positive
//! and negative sets for each family. Ports use one set for both families.
use super::Variables;
use anyhow::{ensure, Context, Result};
use ipnet::IpNet;
use num_traits::PrimInt;
use std::net::IpAddr;

#[cfg(test)]
mod addresses;
#[cfg(test)]
mod tests;

pub(super) type Intervals<T> = Box<[(T, T)]>;

pub(super) fn contains<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    let i = ranges.partition_point(|&(_, end)| end < value);
    ranges.get(i).is_some_and(|&(start, _)| start <= value)
}

#[derive(Default)]
struct Ranges<T> {
    positive: Vec<(T, T)>,
    negative: Vec<(T, T)>,
}

impl<T: PrimInt> Ranges<T> {
    fn push(&mut self, negated: bool, bounds: (T, T)) {
        if negated {
            self.negative.push(bounds);
        } else {
            self.positive.push(bounds);
        }
    }

    // Sweep inclusive ranges, keeping boundaries between overlapping groups.
    // There is no closing edge beyond MAX (including IPv6's last address).
    fn compile(mut self, reject_full_negation: bool) -> Result<Intervals<T>> {
        if self.positive.is_empty() && !self.negative.is_empty() {
            self.positive.push((T::zero(), T::max_value()));
        }
        if self.negative.is_empty() && self.positive.len() <= 1 {
            return Ok(self.positive.into_boxed_slice());
        }
        let mut edges = Vec::with_capacity(2 * (self.positive.len() + self.negative.len()));
        for (index, ranges) in [self.positive, self.negative].into_iter().enumerate() {
            for (start, end) in ranges {
                edges.push((start, index, 1));
                if end != T::max_value() {
                    edges.push((end + T::one(), index, -1));
                }
            }
        }
        edges.sort_unstable_by_key(|e| e.0);
        let mut counts = [0i32; 2];
        let mut cursor = T::zero();
        let mut result = Vec::new();
        let mut full_negation = true;
        for (position, index, delta) in edges {
            if position > cursor && counts[1] == 0 {
                full_negation = false;
                if counts[0] > 0 {
                    result.push((cursor, position - T::one()));
                }
            }
            counts[index] += delta;
            cursor = position;
        }
        if counts[1] == 0 {
            full_negation = false;
            if counts[0] > 0 {
                result.push((cursor, T::max_value()));
            }
        }
        ensure!(!reject_full_negation || !full_negation, "entire range negated");
        Ok(result.into_boxed_slice())
    }
}

struct Expression<'a> {
    vars: &'a Variables,
    remaining: usize,
}

impl<'a> Expression<'a> {
    fn new(vars: &'a Variables) -> Self {
        Self { vars, remaining: 65536 }
    }

    fn resolve(&self, group: &str, name: &str) -> Result<&'a str> {
        self.vars.get(&format!("vars.{group}-groups.{name}")).map(String::as_str)
            .with_context(|| format!("unknown {group} variable {name}"))
    }

    // Split only at top-level commas. A terminal comma is allowed but an
    // empty item in the middle is an error. Keep the final item's position
    // for the reference port parser's inherited-negation semantics.
    fn terms<'s>(&mut self, input: &'s str, ports: bool) -> Result<Vec<(&'s str, bool, bool)>> {
        let mut result = Vec::new();
        let mut depth = 0usize;
        let mut start = 0;
        let mut push = |s: &'s str, last| -> Result<()> {
            self.remaining = self.remaining.checked_sub(1).context("group expansion limit exceeded")?;
            let s = s.trim_start();
            let item = s.trim_start_matches('!');
            ensure!(!item.is_empty(), "empty group item");
            result.push((item, s.len() != item.len(), last));
            Ok(())
        };
        // A colon in the port grammar starts a range until ']' or a
        // comma at depth zero or one. Nested commas do not end a range.
        let mut range = false;
        for (i, byte) in input.bytes().enumerate() {
            if ports {
                match byte {
                    b':' => range = true,
                    b']' => range = false,
                    b',' if depth <= 1 => range = false,
                    b'!' => ensure!(!range, "negated value in port range"),
                    _ => {}
                }
            }
            match byte {
                b'[' => depth += 1,
                b']' => depth = depth.checked_sub(1).context("unexpected ]")?,
                b',' if depth == 0 => {
                    push(&input[start..i], false)?;
                    start = i + 1;
                }
                _ => {}
            }
        }
        ensure!(depth == 0, "unterminated nested list");
        if start < input.len() || start == 0 {
            push(&input[start..], true)?;
        }
        Ok(result)
    }
}

#[derive(Eq, PartialEq, Hash)]
pub(super) struct Networks {
    pub(super) v4: Intervals<u32>,
    pub(super) v6: Intervals<u128>,
    pub(super) complex: bool,
}

impl Networks {
    pub(super) fn parse(input: &str, vars: &Variables) -> Result<Self> {
        let mut groups = AddressGroups::default();
        groups.add(input, &mut Expression::new(vars), 0)?;
        groups.compile()
    }

    pub(super) fn matches(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => contains(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => contains(&self.v6, u128::from(v6)),
        }
    }
}

fn address(value: &str) -> Result<(IpAddr, IpAddr)> {
    if let Some((first, last)) = value.split_once('-') {
        let first: IpAddr = first.parse()?;
        let last: IpAddr = last.parse()?;
        ensure!(first.is_ipv4() == last.is_ipv4() && first <= last, "invalid address range");
        return Ok((first, last));
    }
    let net = if let Some((ip, mask)) = value.split_once('/') {
        if mask.contains('.') {
            ipnet::Ipv4Net::with_netmask(ip.parse()?, mask.parse()?)?.into()
        } else {
            value.parse()?
        }
    } else {
        IpNet::from(value.parse::<IpAddr>()?)
    };
    Ok((net.network(), net.broadcast()))
}

#[derive(Default)]
struct AddressGroups {
    v4: Ranges<u32>,
    v6: Ranges<u128>,
    complex: bool,
}

impl AddressGroups {
    fn add(&mut self, input: &str, expr: &mut Expression, depth: usize) -> Result<()> {
        ensure!(depth < 64, "address group recursion limit exceeded");
        for (item, negated, _) in expr.terms(input, false)? {
            self.complex |= negated;
            let group = if let Some(name) = item.strip_prefix('$') {
                Some(expr.resolve("address", name)?)
            } else if let Some(list) = item.strip_prefix('[') {
                Some(list.strip_suffix(']').context("unterminated address list")?)
            } else {
                None
            };
            if let Some(group) = group {
                if negated {
                    // A negated group must retain holes in its own exclusions.
                    let mut sub = Self::default();
                    sub.add(group, expr, depth + 1)?;
                    let ranges = sub.compile()?;
                    self.v4.negative.extend(ranges.v4);
                    self.v6.negative.extend(ranges.v6);
                } else {
                    self.add(group, expr, depth + 1)?;
                }
            } else if item.eq_ignore_ascii_case("any") {
                self.v4.push(negated, (0, u32::MAX));
                self.v6.push(negated, (0, u128::MAX));
            } else {
                self.complex |= item.contains('-');
                match address(item)? {
                    (IpAddr::V4(a), IpAddr::V4(b)) => self.v4.push(negated, (a.into(), b.into())),
                    (IpAddr::V6(a), IpAddr::V6(b)) => self.v6.push(negated, (a.into(), b.into())),
                    _ => unreachable!("address ranges stay within a single family"),
                }
            }
        }
        Ok(())
    }

    fn compile(self) -> Result<Networks> {
        // The reference rejects full IPv4 exclusions even in mixed groups.
        let v4 = self.v4.compile(true)?;
        let v6 = self.v6.compile(false)?;
        ensure!(!v4.is_empty() || !v6.is_empty(), "empty address group");
        Ok(Networks { v4, v6, complex: self.complex })
    }
}

fn port(item: &str) -> Result<(u16, u16)> {
    let item = item.trim_start();
    ensure!(item.len() < 16, "port expression too long");
    if let Some((a, b)) = item.split_once(':') {
        let a = if a.is_empty() { 0 } else { a.parse()? };
        let b = if b.is_empty() { u16::MAX } else { b.parse()? };
        ensure!(a <= b, "invalid port range");
        Ok((a, b))
    } else if item.eq_ignore_ascii_case("any") {
        Ok((0, u16::MAX))
    } else {
        let p = item.parse()?;
        Ok((p, p))
    }
}

impl Ranges<u16> {
    fn add(&mut self, input: &str, expr: &mut Expression, depth: usize, inherit: bool) -> Result<()> {
        ensure!(depth <= 64, "port group recursion limit exceeded");
        for (item, negated, last) in expr.terms(input, true)? {
            if let Some(name) = item.strip_prefix('$') {
                let group = expr.resolve("port", name)?;
                self.add(group, expr, depth + 1, inherit ^ negated)?;
            } else if let Some(list) = item.strip_prefix('[') {
                let list = list.strip_suffix(']').context("unterminated port list")?;
                self.add(list, expr, depth + 1, inherit || negated)?;
            } else {
                let negative = if last { inherit ^ negated } else { inherit || negated };
                self.push(negative, port(item).with_context(|| format!(r#"failed to parse port "{item}""#))?);
            }
        }
        Ok(())
    }
}

// The UDP tunnel decoders use the start of each compiled interval.
// Unlike a signature, a decoder keeps earlier entries on a parse error.
// Keep this recovery out of the rule and application port parsers.
pub(crate) fn decoder_ports(input: &str, vars: &Variables) -> (Intervals<u16>, Option<String>) {
    let mut ranges = Ranges::default();
    let issue = ranges.add(input, &mut Expression::new(vars), 0, false).err();
    let message = issue.map(|error| {
        let reason = error.to_string();
        if let Some(name) = reason.strip_prefix("unknown port variable ") {
            format!(r#"Error: rule-vars: Variable "{name}" is not defined in configuration file"#)
        } else {
            format!("Error: detect:  {reason}")
        }
    });
    let ports = ranges.compile(false).unwrap_or_default();
    if ports.is_empty() && message.is_none() {
        return (ports, Some("Error: detect: no ports left after merging ports with negated ports".into()));
    }
    (ports, message)
}

pub(super) fn ports(input: &str, vars: &Variables) -> Result<Intervals<u16>> {
    let mut ranges = Ranges::default();
    ranges.add(input, &mut Expression::new(vars), 0, false)?;
    let result = ranges.compile(true)?;
    ensure!(!result.is_empty(), "empty port group");
    Ok(result)
}

// Configuration validation checks each definition before signature parsing.
// A valid definition may be empty after subtraction when used by itself,
// yet extend another group. Only reject that result on a complete endpoint.
pub(crate) fn validate(vars: &Variables, addresses: bool) -> Result<()> {
    let prefix = if addresses { "vars.address-groups." } else { "vars.port-groups." };
    for (name, value) in vars.range(prefix.to_owned()..).take_while(|(key, _)| key.starts_with(prefix)) {
        let mut expr = Expression::new(vars);
        let validate = || format!("invalid rule variable {name}");
        if addresses {
            let mut group = AddressGroups::default();
            group.add(value, &mut expr, 0).with_context(validate)?;
            group.v4.compile(true).with_context(validate)?;
        } else {
            let mut group = Ranges::default();
            group.add(value, &mut expr, 0, false).with_context(validate)?;
            group.compile(true).with_context(validate)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod legacy;

#[cfg(test)]
mod groups;

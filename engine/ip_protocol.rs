//! The Suricata protocol table is independent of the host's /etc/protocols.
//! Keep spellings and case from src/util-proto-name.c. Empty fields
//! represent unassigned names or absent aliases.
use anyhow::{ensure, Context, Result};

const NAMES: [(&str, &str); 144] = [
    ("HOPOPT", "ip"), ("ICMP", "icmp"), ("IGMP", "igmp"), ("GGP", "ggp"),
    ("IP-in-IP", "ipencap"), ("ST", "st"), ("TCP", "tcp"), ("CBT", ""),
    ("EGP", "egp"), ("IGP", "igp"), ("BBN-RCC-MON", ""), ("NVP-II", ""),
    ("PUP", "pup"), ("ARGUS", ""), ("EMCON", ""), ("XNET", ""),
    ("CHAOS", ""), ("UDP", "udp"), ("MUX", ""), ("DCN-MEAS", ""),
    ("HMP", "hmp"), ("PRM", ""), ("XNS-IDP", "xns-idp"), ("TRUNK-1", ""),
    ("TRUNK-2", ""), ("LEAF-1", ""), ("LEAF-2", ""), ("RDP", "rdp"),
    ("IRTP", ""), ("ISO-TP4", "iso-tp4"), ("NETBLT", ""), ("MFE-NSP", ""),
    ("MERIT-INP", ""), ("DCCP", "dccp"), ("3PC", ""), ("IDPR", ""),
    ("XTP", "xtp"), ("DDP", "ddp"), ("IDPR-CMTP", "idpr-cmtp"), ("TP++", ""),
    ("IL", ""), ("IPv6", "ipV6"), ("SDRP", ""), ("IPv6-Route", "ipv6-route"),
    ("IPv6-Frag", "ipv6-frag"), ("IDRP", "idrp"), ("RSVP", "rsvp"), ("GRE", "gre"),
    ("DSR", ""), ("BNA", ""), ("ESP", "esp"), ("AH", "ah"),
    ("I-NLSP", ""), ("SwIPe", ""), ("NARP", ""), ("MOBILE", ""),
    ("TLSP", ""), ("SKIP", "skip"), ("IPv6-ICMP", "ipv6-icmp"), ("IPv6-NoNxt", "ipv6-nonxt"),
    ("IPv6-Opts", "ipv6-opts"), ("Any", ""), ("CFTP", ""), ("Any", ""),
    ("SAT-EXPAK", ""), ("KRYPTOLAN", ""), ("RVD", ""), ("IPPC", ""),
    ("Any", ""), ("SAT-MON", ""), ("VISA", ""), ("IPCU", ""),
    ("CPNX", ""), ("CPHB", "cphb"), ("WSN", ""), ("PVP", ""),
    ("BR-SAT-MON", ""), ("SUN-ND", ""), ("WB-MON", ""), ("WB-EXPAK", ""),
    ("ISO-IP", ""), ("VMTP", "vmtp"), ("SECURE-VMTP", ""), ("VINES", ""),
    ("TTP", ""), ("NSFNET-IGP", ""), ("DGP", ""), ("TCF", ""),
    ("EIGRP", "eigrp"), ("OSPF", "ospf"), ("Sprite-RPC", ""), ("LARP", ""),
    ("MTP", ""), ("AX.25", "ax.25"), ("OS", "ipip"), ("MICP", ""),
    ("SCC-SP", ""), ("ETHERIP", "etherip"), ("ENCAP", "encap"), ("Any", ""),
    ("GMTP", "GMTP"), ("IFMP", ""), ("PNNI", ""), ("PIM", "pim"),
    ("ARIS", ""), ("SCPS", ""), ("QNX", ""), ("A/N", ""),
    ("IPComp", "ipcomp"), ("SNP", ""), ("Compaq-Peer", ""), ("IPX-in-IP", ""),
    ("VRRP", "vrrp"), ("PGM", ""), ("Any", ""), ("L2TP", "l2tp"),
    ("DDX", ""), ("IATP", ""), ("STP", ""), ("SRP", ""),
    ("UTI", ""), ("SMP", ""), ("SM", ""), ("PTP", ""),
    ("IS-IS", "isis"), ("FIRE", ""), ("CRTP", ""), ("CRUDP", ""),
    ("SSCOPMCE", ""), ("IPLT", ""), ("SPS", ""), ("PIPE", ""),
    ("SCTP", "sctp"), ("FC", "fc"), ("RSVP-E2E-IGNORE", ""), ("Mobility", "mobility-header"),
    ("UDPLite", "udplite"), ("MPLS-in-IP", "mpls-in-ip"), ("manet", ""), ("HIP", "hip"),
    ("Shim6", "shim6"), ("WESP", "wesp"), ("ROHC", "rohc"), ("Ethernet", ""),
];

pub(crate) fn name(number: u8) -> &'static str {
    if let Some(&(label, _)) = NAMES.get(number as usize).filter(|entry| !entry.0.is_empty()) {
        return label
    }
    static NUMBERS: std::sync::LazyLock<[String; 256]> =
        std::sync::LazyLock::new(|| std::array::from_fn(|n| n.to_string()));
    &NUMBERS[number as usize]
}

fn by_name(input: &str) -> Option<u8> {
    if input.is_empty() { return None }
    // The reference inserts aliases after the canonical table. Later
    // entries win when a name repeats (in particular "Any" at 114).
    NAMES.iter().rposition(|&(_, alias)| alias == input)
        .or_else(|| NAMES.iter().rposition(|&(name, _)| name == input))
        .map(|i| i as u8)
}

#[derive(Clone, Copy)]
enum Test { Equal(u8), Above(u8), Below(u8), Except(u8) }

impl Test {
    fn parse(value: &str) -> Result<Self> {
        let value = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value);
        let (op, label) = match value.as_bytes().first() {
            Some(b'!' | b'<' | b'>') => value.split_at(1),
            _ => ("", value),
        };
        let label = label.trim_start();
        let n = if label.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            label.parse::<u8>().with_context(|| format!("Malformed protocol number: {label}"))?
        } else {
            by_name(label).with_context(|| format!("Unknown protocol name: {label:?}"))?
        };
        Ok(match op {
            "!" => Self::Except(n),
            ">" => Self::Above(n),
            "<" => Self::Below(n),
            _ => Self::Equal(n),
        })
    }
}

/// Compile repeated ip_proto keywords to one protocol bitmap. Preserve
/// the bounds independently because a later exclusion can mask an endpoint.
pub(crate) struct Set {
    bits: [u8; 32],
    lower: Option<u8>,
    upper: Option<u8>,
    equal: bool,
    excluded: bool,
}

impl Default for Set {
    fn default() -> Self {
        Self { bits: [0xff; 32], lower: None, upper: None, equal: false, excluded: false }
    }
}

impl Set {
    pub(crate) fn add(&mut self, value: &str) -> Result<()> {
        let test = Test::parse(value)?;
        ensure!(!self.equal, "ip_proto equality cannot be combined with another test");
        match test {
            Test::Equal(n) => {
                ensure!(!self.excluded && self.lower.is_none() && self.upper.is_none(),
                    "ip_proto equality cannot be combined with another test");
                self.equal = true;
                self.bits.fill(0);
                self.bits[usize::from(n / 8)] = 1 << (n % 8);
            }
            Test::Above(n) => {
                ensure!(self.lower.is_none(), "duplicate lower ip_proto bound");
                ensure!(self.upper.is_none_or(|upper| n < upper), "inverted ip_proto range");
                self.lower = Some(n);
                let i = usize::from(n / 8);
                self.bits[..i].fill(0);
                self.bits[i] &= 0xfe << (n % 8);
            }
            Test::Below(n) => {
                ensure!(self.upper.is_none(), "duplicate upper ip_proto bound");
                ensure!(self.lower.is_none_or(|lower| n > lower), "inverted ip_proto range");
                self.upper = Some(n);
                let i = usize::from(n / 8);
                self.bits[i + 1..].fill(0);
                self.bits[i] &= (1 << (n % 8)) - 1;
            }
            Test::Except(n) => {
                self.excluded = true;
                self.bits[usize::from(n / 8)] &= !(1 << (n % 8));
            }
        }
        Ok(())
    }

    pub(crate) fn contains(&self, n: u8) -> bool {
        self.bits[usize::from(n / 8)] & (1 << (n % 8)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_name_test01() {
        for alias in ["tcp", "TCP"] { assert_eq!(by_name(alias), Some(6)); }
        for alias in ["TcP", "Invalid", "IP"] { assert_eq!(by_name(alias), None); }
        assert_eq!(by_name("Ethernet"), Some(143));
        for alias in ["ip", "HOPOPT"] { assert_eq!(by_name(alias), Some(0)); }
        assert_eq!(by_name("Any"), Some(114));
        assert_eq!(name(103), "PIM");
        assert_eq!(name(255), "255");
    }

    #[test]
    fn parse01() { assert!(Test::parse("999").is_err()); }

    #[test]
    fn parse02() { assert!(Test::parse("foobarbooeek").is_err()); }

    // src/detect-ipproto.c checks the exact bit patterns after setup.
    // Use all 256 protocol numbers to test the lookup and the bitmap.
    fn check(options: &[&str], expected: impl Fn(u8) -> bool) {
        let mut set = Set::default();
        for option in options { set.add(option).unwrap(); }
        for n in 0..=255 {
            assert_eq!(set.contains(n), expected(n), "protocol {n}");
        }
    }

    macro_rules! valid {
        ($test:ident, $args:expr, $expected:expr) => {
            #[test]
            fn $test() { check($args, $expected); }
        };
    }

    macro_rules! invalid {
        ($test:ident, $args:expr, $last:literal) => {
            #[test]
            fn $test() {
                let mut set = Set::default();
                for value in $args { set.add(value).unwrap(); }
                let previous = set.bits;
                assert!(set.add($last).is_err());
                assert_eq!(set.bits, previous);
            }
        };
    }

    valid!(setup01, &["14"], |n| n == 14);
    valid!(setup02, &["tcp"], |n| n == 6);
    valid!(setup03, &["<14"], |n| n < 14);
    valid!(setup04, &[">14"], |n| n > 14);
    valid!(setup05, &["!14"], |n| n != 14);
    invalid!(setup06, ["14"], "15");
    invalid!(setup07, ["14"], "<15");
    invalid!(setup08, ["14"], ">15");
    invalid!(setup09, ["14"], "!15");
    invalid!(setup10, [">14"], "15");
    invalid!(setup11, ["<14"], "15");
    invalid!(setup12, ["!14"], "15");
    invalid!(setup13, [">14"], ">15");
    invalid!(setup14, ["<14"], "<15");
    invalid!(setup15, ["<14"], ">34");
    invalid!(setup16, [">34"], "<14");
    invalid!(setup17, ["<11"], ">13");
    invalid!(setup18, [">13"], "<11");
    invalid!(setup19, ["<11", "!13"], ">36");
    invalid!(setup20, ["<11"], ">36");
    invalid!(setup21, ["!13", "<11"], ">36");
    invalid!(setup22, ["!13", ">36"], "<11");
    invalid!(setup23, [">36"], "<11");
    invalid!(setup24, [">36", "!13"], "<11");
    invalid!(setup33, ["!34", "<11"], ">36");
    invalid!(setup34, ["!34", ">36"], "<11");
    invalid!(setup36, [">36", "!34"], "<11");
    invalid!(setup43, ["!4", "<13"], ">34");
    invalid!(setup44, ["!4", ">34"], "<13");
    invalid!(setup45, ["<13", "!4"], ">34");
    invalid!(setup56, ["<13", "!37"], ">34");
    valid!(setup75, &["!8", ">10"], |n| n > 10);
    valid!(setup76, &[">10", "!8"], |n| n > 10);
    invalid!(setup129, ["<10"], ">10");
    invalid!(setup130, [">10"], "<10");
    valid!(setup131, &["<10", "!10"], |n| n < 10);
    valid!(setup132, &["!10", "<10"], |n| n < 10);
    #[test]
    fn setup145() {
        let options = &["!27", "!34", ">8", "!38", "!4", "!29", "<36", "!14", "!10", "!30"];
        check(options, |n| n > 8 && n < 36 && !matches!(n, 10 | 14 | 27 | 29 | 30 | 34));
        let mut set = Set::default();
        for value in options { set.add(value).unwrap(); }
        assert_eq!(&set.bits[..5], &[0, 0xba, 0xff, 0x97, 0x0b]);
        assert_eq!(set.bits[5..], [0; 27]);
    }
}

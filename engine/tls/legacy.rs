//! The same three TLS records appear in the five certificate buffer tests
//! in src/tests/detect-tls-*.c. Feed each record separately to check when
//! a match first becomes available.
use super::*;

fn inspect(text: &str) {
    inspect_at(text, 0, [CLIENT_HELLO, SERVER_HELLO, CERTIFICATE]);
}

fn inspect_at(text: &str, when: i64, messages: [&str; 3]) {
    let rule = Rule::parse(text).unwrap();
    let mut state = State::default();
    let mut flow = crate::legacy::tcp_flow(443);
    flow.end = chrono::DateTime::from_timestamp(when, 0).unwrap();
    for ((dir, expected), message) in [(0, false), (1, false), (1, true)].into_iter().zip(messages) {
        let bytes = hex::decode(message).unwrap();
        assert_eq!(state.feed(dir, &bytes, std::slice::from_ref(&rule).into()), bytes.len());
        assert_eq!(rule.matches_tls(&flow, &state, dir, false), expected);
    }
}

#[test]
fn certs02() {
    inspect(r#"alert tls any any -> any any (msg:"Test tls.certs"; tls.certs; content:"|06 09 2a 86 48|"; sid:1;)"#);
}

#[test]
fn fingerprint02() {
    inspect(r#"alert tls any any -> any any (msg:"Test tls.cert_fingerprint"; tls.cert_fingerprint; content:"4a:a3:66:76:82:cb:6b:23:bb:c3:58:47:23:a4:63:a7:78:a4:a1:18"; sid:1;)"#);
}

#[test]
fn issuer02() {
    inspect(r#"alert tls any any -> any any (msg:"Test tls.cert_issuer"; tls.cert_issuer; content:"google"; nocase; sid:1;)"#);
}

#[test]
fn serial02() {
    inspect(r#"alert tls any any -> any any (msg:"Test tls.cert_serial"; tls.cert_serial; content:"5C:19:B7:B1:32:3B:1C:A1"; sid:1;)"#);
}

#[test]
fn subject02() {
    inspect(r#"alert tls any any -> any any (msg:"Test tls.cert_subject"; tls.cert_subject; content:"google"; nocase; sid:1;)"#);
}

const CLIENT_HELLO: &str = concat!(
    "16030100c8010000c40303d6085aa2865b85d440abbec0bc41f226f0fe21ee8b4c7e07c8ecd200464cebb7000016c02b",
    "c02fc00ac009c013c01400330039002f0035000a0100008500000012001000000d7777772e676f6f676c652e6e6fff01",
    "000100000a00080006001700180019000b0002010000230000337400000010002900270568322d31360568322d313505",
    "68322d313402683208737064792f332e3108687474702f312e31000500050100000000000d0016001404010501060102",
    "01040305030603020304020202",
);

const SERVER_HELLO: &str = concat!(
    "16030300480200004403035791b863dddbbb23cf0b43021d4611275c98cf67e1943d627d38482123a5623100c02f0000",
    "1cff010001000000000000230000001000050003026832000b00020100",
);

const CERTIFICATE: &str = concat!(
    "16030304930b00048f00048c000489308204853082036da00302010202085c19b7b1323b1ca1300d06092a864886f70d",
    "01010b05003049310b300906035504061302555331133011060355040a130a476f6f676c6520496e6331253023060355",
    "0403131c476f6f676c6520496e7465726e657420417574686f72697479204732301e170d313630373133313332343532",
    "5a170d3136313030353133313630305a3065310b30090603550406130255533113301106035504080c0a43616c69666f",
    "726e69613116301406035504070c0d4d6f756e7461696e205669657731133011060355040a0c0a476f6f676c6520496e",
    "633114301206035504030c0b2a2e676f6f676c652e6e6f30820122300d06092a864886f70d01010105000382010f0030",
    "82010a0282010100a50ab9b1ca36d1ae22380706c91a564fbbdfa86dbdee7616bc533c036a5c9450872f28b44ed59b8f",
    "fe02de2a8301f945610e660e2422e259660dd3e9778a7e42aa5af905bf30c7032bdca69ce09f0df12819f8f202fabd62",
    "a0f3022bcdf709043b52d8654b4a70e457c92e2af69c6ed8de0152c96fe9ef82bc0b95b2efcb91a60b2d14c600a93386",
    "6400d49219533dfdcdc61af20e67c21d2ce0e829971cb6c4b2020c83b86061f5612d735e854dbd0de71a37568de5500c",
    "c9644c11eaf3cb2634bd02f5c1fba2ec27bb60be0bf6e73c2dc9e7b03028173d90f1638e49f7157821cc45e686b2d8b0",
    "2e5ab058d3b61140ae811f6b7aaf4050f92e818bec26113f0203010001a38201533082014f301d0603551d2504163014",
    "06082b0601050507030106082b0601050507030230210603551d11041a3018820b2a2e676f6f676c652e6e6f8209676f",
    "6f676c652e6e6f306806082b06010505070101045c305a302b06082b06010505073002861f687474703a2f2f706b692e",
    "676f6f676c652e636f6d2f47494147322e637274302b06082b06010505073001861f687474703a2f2f636c69656e7473",
    "312e676f6f676c652e636f6d2f6f637370301d0603551d0e04160414c65387422dc8ee7a621e83db0de232eb8baf6940",
    "300c0603551d130101ff04023000301f0603551d230418301680144add06161bbcf668b576f581b6bb621aba5a812f30",
    "210603551d20041a3018300c060a2b06010401d6790205013008060667810c01020230300603551d1f042930273025a0",
    "23a021861f687474703a2f2f706b692e676f6f676c652e636f6d2f47494147322e63726c300d06092a864886f70d0101",
    "0b050003820101007b2700468ffd5bffcb059bf7f168f69a7bba53df63ed119439f2d020cda3c498a51074e7106d07f8",
    "338705430e647709184f382e45aea8343aa833ac9ddd25915943be0f87162fb527fdce2f355d12a166acf795380fe5b1",
    "1818e68052318a6602521aa4326a6105cf1df99073f0eb20317b2ec0b0fb5cccdc765572afb105f4adf9d7735c2cbf0d",
    "8418011d4d08a94e37b758c4050e6563d28802f5821708d58f80c78229bbe104bef6e18cbc3af8f956dadc8ec6e66398",
    "1208412c9d7c820d1eeabade3209da52244fccb609338b00f983b3c6a49049832d36d91178d0629fc48f84ba7faa04f1",
    "d9a4ad5d63ee72c64dd14b418f400f7dcdb82e5b6e21c93d",
);

fn period(value: &str, low: i64, high: i64) {
    for before in [false, true] {
        let Validity::Period { before: field, low: start, high: end } =
            Validity::parse(before, value).unwrap() else { panic!("expected certificate period") };
        assert_eq!((field, start, end), (before, low, high));
    }
}

#[test]
fn validity_parse01() {
    period("1430000000", 1430000000, 1430000000);
}

#[test]
fn validity_parse02() {
    period(">1430000000", 1430000000, i64::MAX);
}

#[test]
fn validity_parse03() {
    period("<1430000000", i64::MIN, 1430000000);
}

#[test]
fn validity_parse04() {
    period("1430000000<>1470000000", 1430000000, 1470000000);
}

#[test]
fn validity_parse05() {
    assert!(Validity::parse(true, "A").is_err());
}

#[test]
fn validity_parse06() {
    assert!(Validity::parse(true, ">1430000000<>1470000000").is_err());
}

#[test]
fn validity_parse07() {
    assert!(Validity::parse(true, "1430000000<>").is_err());
}

#[test]
fn validity_parse08() {
    assert!(Validity::parse(true, "<>1430000000").is_err());
}

#[test]
fn validity_parse09() {
    assert!(Validity::parse(true, "").is_err());
}

#[test]
fn validity_parse10() {
    assert!(Validity::parse(true, " ").is_err());
}

#[test]
fn validity_parse11() {
    assert!(Validity::parse(true, "1490000000<>1430000000").is_err());
}

#[test]
fn validity_parse12() {
    period("1430000000 <> 1490000000", 1430000000, 1490000000);
}

#[test]
fn validity_parse13() {
    period("> 1430000000 ", 1430000000, i64::MAX);
}

#[test]
fn validity_parse14() {
    period("<   1490000000 ", i64::MIN, 1490000000);
}

#[test]
fn validity_parse15() {
    period("   1490000000 ", 1490000000, 1490000000);
}

#[test]
fn validity_parse16() {
    period("2015-10", 1443657600, 1443657600);
}

#[test]
fn validity_parse17() {
    period(">2015-10-22", 1445472000, i64::MAX);
}

#[test]
fn validity_parse18() {
    period("<2015-10-22 23", i64::MIN, 1445554800);
}

#[test]
fn validity_parse19() {
    period("2015-10-22 23:59", 1445558340, 1445558340);
}

#[test]
fn validity_parse20() {
    period("2015-10-22 23:59:59", 1445558399, 1445558399);
}

#[test]
fn validity_parse21() {
    period("2015-10-22T23", 1445554800, 1445554800);
}

#[test]
fn validity_parse22() {
    period("2015-10-22T23:59", 1445558340, 1445558340);
}

#[test]
fn validity_parse23() {
    period("2015-10-22T23:59:59", 1445558399, 1445558399);
}

#[test]
fn validity_parse24() {
    period("1970-01-01T00:00:00", 0, 0);
}

#[test]
fn validity_parse25() {
    period("1969-12-31T23:59:59", -1, -1);
}

#[test]
fn validity_parse26() {
    period("<2015", i64::MIN, 1422748800);
}

#[test]
fn validity_parse27() {
    period(">2020", 1580515200, i64::MAX);
}

#[test]
fn validity_detect01() {
    inspect(r#"alert tls any any -> any any (msg:"Test tls_cert_notbefore"; tls_cert_notbefore:<2016-07-20; sid:1;)"#);
    inspect(r#"alert tls any any -> any any (msg:"Test tls_cert_notafter"; tls_cert_notafter:>2016-09-01; sid:2;)"#);
}

#[test]
fn valid_detect01() {
    inspect_at(r#"alert tls any any -> any any (msg:"Test tls_cert_valid"; tls_cert_valid; sid:1;)"#,
        1474978656, [CLIENT_HELLO, SERVER_HELLO, CERTIFICATE]);
}

#[test]
fn expired_detect01() {
    inspect_at(r#"alert tls any any -> any any (msg:"Test tls_cert_expired"; tls_cert_expired; sid:1;)"#,
        1474978656, [EXPIRED_CLIENT_HELLO, EXPIRED_SERVER_HELLO, EXPIRED_CERTIFICATE]);
}

const EXPIRED_CLIENT_HELLO: &str = concat!(
    "160303005a0100005603036287a4113e11327dbc5b63b7af558d465b8fac500290e35503feada6925675f90000080035",
    "002f000a00ff01000025000000170015000012657870697265642e62616473736c2e636f6d000d0006000404010201",
);

const EXPIRED_SERVER_HELLO: &str = concat!(
    "160303005502000051030322a1d8d03c8d327e4f6027f60c997a8e6e52a5f4202ea1a40bd5809becbd2c6c207a9bcc6b",
    "bf3dfc7c3178651ecc410b8b3d4ede45e520f5bd8e99cec2ad880827002f00000900000000ff01000100",
);

const EXPIRED_CERTIFICATE: &str = concat!(
    "16030305590b00055500055200054f3082054b30820433a00302010202104ae79549fa9abe3f100f17a478e16909300d",
    "06092a864886f70d01010b0500308190310b3009060355040613024742311b3019060355040813124772656174657220",
    "4d616e636865737465723110300e0603550407130753616c666f7264311a3018060355040a1311434f4d4f444f204341",
    "204c696d69746564313630340603550403132d434f4d4f444f2052534120446f6d61696e2056616c69646174696f6e20",
    "53656375726520536572766572204341301e170d3135303430393030303030305a170d3135303431323233353935395a",
    "30593121301f060355040b1318446f6d61696e20436f6e74726f6c2056616c696461746564311d301b060355040b1314",
    "506f73697469766553534c2057696c6463617264311530130603550403140c2a2e62616473736c2e636f6d3082012230",
    "0d06092a864886f70d01010105000382010f003082010a0282010100c204ecf88cee04c2b3d850d57058cc9318eb5ca8",
    "6849b022b5f9959eb12b2c763e6cc04b604c4ceab2b4c00f80b6b0f972c98602f95c415d132b7f71c44bbce9942e5037",
    "a6671c618cf64142c546d31687279f74eb0a9d11522621736c844c7955e4d16be8063d481552adb328dbaaff6eff6095",
    "4a776b39f124d131b6dd4dc0c4fc53b96d42adb57cfeaef515d23348e72271c7c2147a6c28ea374adfea6cb572b47e5a",
    "a216dc69b15744db0a12abdec30f47745c4122e19af91b93e6ad2206292eb1ba491c0c279ea3fb8bf7407200ac9208d9",
    "8c5784538105cbe6fe6b5498402785c710bb7370ef6918410745557cf9643f3d2cc3a97ceb931a4c86d1ca8502030100",
    "01a38201d5308201d1301f0603551d2304183016801490af6a3a945a0bd890ea125673df43b43a28dae7301d0603551d",
    "0e041604149deec17b810b3a476971187d113793bca51b3ffb300e0603551d0f0101ff0404030205a0300c0603551d13",
    "0101ff04023000301d0603551d250416301406082b0601050507030106082b06010505070302304f0603551d20044830",
    "46303a060b2b06010401b23101020207302b302906082b06010505070201161d68747470733a2f2f7365637572652e63",
    "6f6d6f646f2e636f6d2f4350533008060667810c01020130540603551d1f044d304b3049a047a0458643687474703a2f",
    "2f63726c2e636f6d6f646f63612e636f6d2f434f4d4f444f525341446f6d61696e56616c69646174696f6e5365637572",
    "6553657276657243412e63726c30818506082b0601050507010104793077304f06082b06010505073002864368747470",
    "3a2f2f6372742e636f6d6f646f63612e636f6d2f434f4d4f444f525341446f6d61696e56616c69646174696f6e536563",
    "75726553657276657243412e637274302406082b060105050730018618687474703a2f2f6f6373702e636f6d6f646f63",
    "612e636f6d30230603551d11041c301a820c2a2e62616473736c2e636f6d820a62616473736c2e636f6d300d06092a86",
    "4886f70d01010b050003820101006a7af1daff03077278c566a14f46430e5f14218c751aeb36e01fa41015ecda33257c",
    "3bb50ac701383d27fd58d9ccea2d69397cbe97ef0bd60b58e78c7fbfb34c1df3b79080a6367c145bec072d023e1b5b63",
    "5b15ab00fa1f3b192ddfe2231011077e727fe2bfb7001b982f2c3fce859a278c102208412b8a3e824efcdd21c6567470",
    "a434f2b1409e2b58a2590f1d48efeb113ec14a9ebc65556dc6a3efd5d496cdf1ae27f7a457143c9441057a8ba13747d7",
    "f57ddcface6f31a2b08ceacc129b22f13470cf7d754a8b68290c1ee996a8cfb0121f5c2aee672f7fbd73f35a01220c70",
    "facd45ef785cce0dfa4ee1efce659f470c4fbb364468565c5659adaa8abc",
);

#[test]
fn stateful_keyword_revisits_live_transaction() {
    // Live TLS state has its own matcher. A failed comparison can
    // change on the same transaction after the hello phase, unlike
    // the indicators attached to a single DNP3 response.
    let live = Rule::parse("alert tls any any -> any any (ssl_state:client_keyx; sid:1;)").unwrap();
    let config = std::collections::BTreeMap::from([("app-layer.protocols.dnp3.enabled".into(), "yes".into())]);
    let indicators = Rule::compile("alert dnp3 any any -> any any (dnp3_ind:device_restart; sid:2;)", &config).unwrap();
    let mut tls = State::default();
    let flow = crate::legacy::established_tcp(443);
    let hello = hex::decode(CLIENT_HELLO).unwrap();
    tls.feed(0, &hello, Default::default());
    assert!(tls.progress(0, false) >= 2);
    assert!(!live.matches_tls(&flow, &tls, 0, false));
    tls.handshake(0, &[16, 0, 0, 0]);
    assert!(live.matches_tls(&flow, &tls, 0, false));
    assert!(!indicators.matches_tls(&flow, &tls, 0, false));
    assert!(indicators.header.dnp3 && !live.header.dnp3);
}

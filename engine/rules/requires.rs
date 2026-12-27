// Shared parser and version evaluator. The two applications supply their
// own feature and keyword registration checks.
fn warn_unknown(keyword: &str) {
    eprintln!("Warning: Unknown requires keyword: {keyword}");
}

pub fn available(expression: &str, config: &std::collections::BTreeMap<String, String>,
                 keywords: &crate::keywords::Extensions) -> anyhow::Result<bool> {
    let req = parse_requires(expression).map_err(|err| anyhow::anyhow!("invalid requires: {err:?}"))?;
    let (_, version) = parse_version(env!("CARGO_PKG_VERSION"))
        .map_err(|_| anyhow::anyhow!("invalid engine version"))?;
    let enabled = |key: &str| !matches!(config.get(key).map(String::as_str), Some("no" | "false" | "0"));
    let feature = |name: &str| match name {
        "ja3" => enabled("app-layer.protocols.tls.enabled") && enabled("app-layer.protocols.tls.ja3-fingerprints"),
        "ja4" => enabled("app-layer.protocols.tls.enabled") && enabled("app-layer.protocols.tls.ja4-fingerprints"),
        _ => false,
    };
    let keyword = |name: &str| match name {
        "email.body_md5" => enabled("app-layer.protocols.smtp.mime.body-md5"),
        _ => keywords.contains_key(name) || crate::keywords::canonical(name).is_some() || name.strip_suffix(".buffer")
            .is_some_and(|proto| crate::template::registered(config, proto).is_some()),
    };
    let status = check_with(feature, keyword, &req, &version);
    if let Err(RequiresError::MissingFeature(feature)) = &status {
        println!("Info: detect-requires: Suricata did not meet the rule requirements: Suricata missing a required feature: feature {feature}");
    }
    Ok(status.is_ok())
}

include!("../../rust/src/detect/requires/native.rs");

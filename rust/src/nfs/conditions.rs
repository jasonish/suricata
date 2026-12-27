pub struct DetectNfsProcedureDataVersion {
    v2: Option<DetectUintData<u32>>,
    v3: Option<DetectUintData<u32>>,
    v4: Option<DetectUintData<u32>>,
}

pub enum DetectNfsProcedureData {
    VersionLiteral(DetectNfsProcedureDataVersion),
    Num(DetectUintData<u32>),
}

pub fn nfs_procedure_parse_aux(s: &str) -> Option<DetectNfsProcedureData> {
    if let Ok((_, ctx)) = detect_parse_uint_inclusive::<u32>(s) {
        return Some(DetectNfsProcedureData::Num(ctx));
    }
    let v2 = detect_parse_uint_enum::<u32, NfsProc2>(s);
    let v3 = detect_parse_uint_enum::<u32, NfsProc3>(s);
    let v4 = detect_parse_uint_enum::<u32, NfsProc4>(s);
    if v2.is_none() && v3.is_none() && v4.is_none() {
        return None;
    }
    return Some(DetectNfsProcedureData::VersionLiteral(
        DetectNfsProcedureDataVersion { v2, v3, v4 },
    ));
}

pub fn nfs_procedure_match_val(proc: u32, nfs_version: u16, ctx: &DetectNfsProcedureData) -> bool {
    match ctx {
        DetectNfsProcedureData::VersionLiteral(ver) => {
            if nfs_version < 3 {
                if let Some(du32v2) = &ver.v2 {
                    return detect_match_uint(du32v2, proc);
                }
            } else if nfs_version == 3 {
                if let Some(du32v3) = &ver.v3 {
                    return detect_match_uint(du32v3, proc);
                }
            } else if let Some(du32v4) = &ver.v4 {
                return detect_match_uint(du32v4, proc);
            }
            return false;
        }
        DetectNfsProcedureData::Num(du32) => {
            return detect_match_uint(du32, proc);
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::detect::uint::DetectUintMode;

    #[test]
    fn nfs_procedure_parse_test() {
        let ctx = nfs_procedure_parse_aux("1430000000").unwrap();
        if let DetectNfsProcedureData::Num(ctx) = ctx {
            assert_eq!(ctx.arg1, 1430000000);
            assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);
        } else {
            panic!("not right enum");
        }

        let ctx = nfs_procedure_parse_aux(">1430000000").unwrap();
        if let DetectNfsProcedureData::Num(ctx) = ctx {
            assert_eq!(ctx.arg1, 1430000000);
            assert_eq!(ctx.mode, DetectUintMode::DetectUintModeGt);
        } else {
            panic!("not right enum");
        }

        let ctx = nfs_procedure_parse_aux("<1430000000").unwrap();
        if let DetectNfsProcedureData::Num(ctx) = ctx {
            assert_eq!(ctx.arg1, 1430000000);
            assert_eq!(ctx.mode, DetectUintMode::DetectUintModeLt);
        } else {
            panic!("not right enum");
        }

        let ctx = nfs_procedure_parse_aux("1430000001<>1470000000").unwrap();
        if let DetectNfsProcedureData::Num(ctx) = ctx {
            assert_eq!(ctx.arg1, 1430000000);
            assert_eq!(ctx.arg2, 1470000001);
            assert_eq!(ctx.mode, DetectUintMode::DetectUintModeRange);
        } else {
            panic!("not right enum");
        }

        assert!(nfs_procedure_parse_aux("A").is_none());
        assert!(nfs_procedure_parse_aux(">1430000000<>1470000000").is_none());
        assert!(nfs_procedure_parse_aux("1430000000<>").is_none());
        assert!(nfs_procedure_parse_aux("<>1430000000").is_none());
        assert!(nfs_procedure_parse_aux("").is_none());
        assert!(nfs_procedure_parse_aux(" ").is_none());
        assert!(nfs_procedure_parse_aux("1490000000<>1430000000").is_none());

        let ctx = nfs_procedure_parse_aux("1430000001 <> 1490000000").unwrap();
        if let DetectNfsProcedureData::Num(ctx) = ctx {
            assert_eq!(ctx.arg1, 1430000000);
            assert_eq!(ctx.arg2, 1490000001);
            assert_eq!(ctx.mode, DetectUintMode::DetectUintModeRange);
        } else {
            panic!("not right enum");
        }

        let ctx = nfs_procedure_parse_aux("> 1430000000 ").unwrap();
        if let DetectNfsProcedureData::Num(ctx) = ctx {
            assert_eq!(ctx.arg1, 1430000000);
            assert_eq!(ctx.mode, DetectUintMode::DetectUintModeGt);
        } else {
            panic!("not right enum");
        }

        let ctx = nfs_procedure_parse_aux("<   1490000000 ").unwrap();
        if let DetectNfsProcedureData::Num(ctx) = ctx {
            assert_eq!(ctx.arg1, 1490000000);
            assert_eq!(ctx.mode, DetectUintMode::DetectUintModeLt);
        } else {
            panic!("not right enum");
        }

        let ctx = nfs_procedure_parse_aux("   1490000000 ").unwrap();
        if let DetectNfsProcedureData::Num(ctx) = ctx {
            assert_eq!(ctx.arg1, 1490000000);
            assert_eq!(ctx.mode, DetectUintMode::DetectUintModeEqual);
        } else {
            panic!("not right enum");
        }
    }
}

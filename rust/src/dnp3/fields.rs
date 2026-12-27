#[repr(u16)]
#[derive(EnumStringU16)]
#[allow(non_camel_case_types)]
pub enum Dnp3IndFlag {
    Device_restart = 0x8000,
    Device_trouble = 0x4000,
    Local_control = 0x2000,
    Need_time = 0x1000,
    Class_3_events = 0x0800,
    Class_2_events = 0x0400,
    Class_1_events = 0x0200,
    All_stations = 0x0100,
    Reserved_1 = 0x0080,
    Reserved_2 = 0x0040,
    Config_corrupt = 0x0020,
    Already_executing = 0x0010,
    Event_buffer_overflow = 0x0008,
    Parameter_error = 0x0004,
    Object_unknown = 0x0002,
    No_func_code_support = 0x0001,
}

fn dnp3_detect_ind_parse(s: &str) -> Option<DetectUintData<u16>> {
    detect_parse_uint_bitflags::<u16, Dnp3IndFlag>(s, DetectBitflagModifier::Any, false)
}

#[repr(u8)]
#[derive(EnumStringU8)]
pub enum Dnp3Func {
    Confirm = 0,
    Read = 1,
    Write = 2,
    Select = 3,
    Operate = 4,
    DirectOperate = 5,
    DirectOperateNr = 6,
    ImmedFreeze = 7,
    ImmedFreezeNr = 8,
    FreezeClear = 9,
    FreezeClearNr = 10,
    FreezeAtTime = 11,
    FreezeAtTimeNr = 12,
    ColdRestart = 13,
    WarmRestart = 14,
    InitializeData = 15,
    InitializeAppl = 16,
    StartAppl = 17,
    StopAppl = 18,
    SaveConfig = 19,
    EnableUnsolicited = 20,
    DisableUnsolicited = 21,
    AssignClass = 22,
    DelayMeasure = 23,
    RecordCurrentTime = 24,
    OpenFile = 25,
    CloseFile = 26,
    DeleteFile = 27,
    GetFileInfo = 28,
    AuthenticateFile = 29,
    AbortFile = 30,
    ActivateConfig = 31,
    AutenthicateReq = 32,
    AutenthicateErr = 33,
    Response = 129,
    UnsolicitedResponse = 130,
    AuthenticateResp = 131,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn dnp3_ind_parse() {
        let ctx = dnp3_detect_ind_parse("0").unwrap();
        assert_eq!(ctx.arg1, 0);
        let ctx = dnp3_detect_ind_parse("1").unwrap();
        assert_eq!(ctx.arg1, 1);
        let ctx = dnp3_detect_ind_parse("0x0").unwrap();
        assert_eq!(ctx.arg1, 0);
        let ctx = dnp3_detect_ind_parse("0x0000").unwrap();
        assert_eq!(ctx.arg1, 0);
        let ctx = dnp3_detect_ind_parse("0x0001").unwrap();
        assert_eq!(ctx.arg1, 1);
        let ctx = dnp3_detect_ind_parse("0x8421").unwrap();
        assert_eq!(ctx.arg1, 0x8421);
        assert!(dnp3_detect_ind_parse("a").is_none());
        let ctx = dnp3_detect_ind_parse("all_stations").unwrap();
        assert_eq!(ctx.arg1, 0x0100);
        let ctx = dnp3_detect_ind_parse("class_1_events , class_2_events").unwrap();
        assert_eq!(ctx.arg1, 0x600);
        assert!(dnp3_detect_ind_parse("something",).is_none());
    }

    #[test]
    fn dnp3_func_parse() {
        let ctx = detect_parse_uint_enum::<u8, Dnp3Func>("0").unwrap();
        assert_eq!(ctx.arg1, 0);
        let ctx = detect_parse_uint_enum::<u8, Dnp3Func>("1").unwrap();
        assert_eq!(ctx.arg1, 1);
        let ctx = detect_parse_uint_enum::<u8, Dnp3Func>("254").unwrap();
        assert_eq!(ctx.arg1, 254);
        let ctx = detect_parse_uint_enum::<u8, Dnp3Func>("255").unwrap();
        assert_eq!(ctx.arg1, 255);
        let ctx = detect_parse_uint_enum::<u8, Dnp3Func>("confirm").unwrap();
        assert_eq!(ctx.arg1, 0);
        let ctx = detect_parse_uint_enum::<u8, Dnp3Func>("CONFIRM").unwrap();
        assert_eq!(ctx.arg1, 0);
        assert!(detect_parse_uint_enum::<u8, Dnp3Func>("").is_none());
        assert!(detect_parse_uint_enum::<u8, Dnp3Func>("-1").is_none());
        assert!(detect_parse_uint_enum::<u8, Dnp3Func>("-2").is_none());
        assert!(detect_parse_uint_enum::<u8, Dnp3Func>("256").is_none());
        assert!(detect_parse_uint_enum::<u8, Dnp3Func>("unknown_function_code").is_none());
    }
}

//! app-layer-smb.c submits eight requests before out-of-order
//! replies. Each direction inspects a transaction before releasing it.
use super::*;

#[test]
fn transaction_cleanup() {
    let mut flow = crate::legacy::established_tcp(445);
    let mut state = State::new(Settings::load(&Default::default()).unwrap(), Budget::default(), false, false, Default::default());
    let mut output = crate::legacy::Alerts::default();
    let mut counts = Stats::default();
    let mut offsets = [0; 2];
    for (dir, ids, cleaned) in [
        (0, &[1, 2, 3, 4, 5, 6, 7, 8][..], 0),
        (1, &[1, 4, 5, 6, 8, 2, 7], 2),
        (1, &[3], 8),
        (0, &[9], 8),
        (1, &[9], 9),
    ] {
        let mut bytes = hex::decode([REQUEST, RESPONSE][dir]).unwrap();
        for &id in ids {
            bytes[28] = id;
            counts.packets += 1;
            let mut packet = files::Inspection { history: Default::default(), state_event: None, hooks: None, flow: &mut flow, rules: Default::default(), output: &mut output,
                number: Some(counts.packets), counts: &mut counts, reverse: dir == 1 };
            let consumed = state.consume(dir, offsets[dir], &bytes, &mut packet).unwrap();
            assert_eq!(consumed, bytes.len());
            offsets[dir] += consumed as u64;
        }
        // The native parser can free a later reply immediately. Its
        // contiguous cleanup boundary is the first still-pending ID.
        let minimum = state.pending.values().map(|(_, tx)| tx["id"].as_u64().unwrap() - 1)
            .min().unwrap_or(flow.transactions);
        assert_eq!(minimum, cleaned);
        assert_eq!(state.pending.len() + output.completed.len(), flow.transactions as usize);
        assert!(state.outstanding.is_empty() && state.inspected.is_empty());
    }
    output.completed.sort_unstable();
    assert_eq!(output.completed, [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert!(state.pending.is_empty());
    assert_eq!((flow.transactions, counts.smb_errors), (9, 0));
}

#[test]
fn response_gap_retires_only_older_requests() {
    let mut flow = crate::legacy::established_tcp(445);
    let mut state = State::new(Settings::load(&Default::default()).unwrap(), Budget::default(), false, false, Default::default());
    let mut output = crate::legacy::Alerts::default();
    let mut packet = files::Inspection { history: Default::default(), state_event: None, hooks: None, flow: &mut flow, rules: Default::default(),
        output: &mut output, number: None, counts: &mut Stats::default(), reverse: false };
    let mut offset = 0;
    let mut bytes = hex::decode(REQUEST).unwrap();
    // The configured transaction limit also applies to outstanding
    // requests. Losing their responses can leave more than 128 open.
    for id in 1..=130 {
        bytes[28] = id;
        assert_eq!(state.consume(0, offset, &bytes, &mut packet).unwrap(), bytes.len());
        offset += bytes.len() as u64;
    }
    assert_eq!(state.pending.len(), 130);
    state.complete_after_gap(0, &mut packet).unwrap();
    assert_eq!(state.pending.len(), 130);
    packet.reverse = true;
    state.complete_after_gap(1, &mut packet).unwrap();
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.pending.values().next().unwrap().1["id"], 130);
    assert_eq!(output.completed, (1..130).collect::<Vec<_>>());
}

const REQUEST: &str = concat!(
    "00000079fe534d4240000100000000000500e01e10000000000000000b00000000000000000000001072d29f36c20814",
    "000000000000000000000000000000000000000039000000020000000000000000000000000000000000000080000000",
    "0000000007000000010000000000000078000000000000000000000000",
);

const RESPONSE: &str = concat!(
    "00000098fe534d4240000100000000000500210011000000000000000b00000000000000000000001072d29f36c20814",
    "00000000000000000000000000000000000000005900000001000000483840b30fa8d301849a2b46f7a8d301483840b3",
    "0fa8d301483840b30fa8d3010000000000000000000000000000000010000000000000009e8fb89100000000015b11bb",
    "000000000000000000000000",
);

//! The five datagrams from app-layer-ike.c. The worker inspects and
//! logs each complete transaction before releasing its packet buffers.
use super::*;

#[test]
fn transaction_cleanup() {
    use crate::decode::{Context, Packet, Protocol};
    let mut table = crate::flow::Table::new(crate::flow::Policy::from_config(&Default::default()).unwrap());
    let datagram = Packet {
        src: "192.0.2.1".parse().unwrap(), dst: "192.0.2.2".parse().unwrap(),
        ttl: 64, sctp: None, ignore_checksum: false, ip_header: &[], options: &[],
        ports: [500, 500], context: Context::default(), proto: Protocol::Udp,
        header: &[1, 244, 1, 244, 0, 8, 0, 0], payload: &[],
    };
    table.track(&datagram, chrono::DateTime::UNIX_EPOCH, 1, 28).unwrap().unwrap();
    let mut flow = table.into_flows().next().unwrap();
    let mut log = crate::legacy::Alerts::default();
    let mut stats = Stats::default();
    for (i, data) in [INITIATOR_SA, RESPONDER_SA, INITIATOR_KEY, RESPONDER_KEY, ENCRYPTED].iter().enumerate() {
        stats.packets += 1;
        let mut queue = crate::driver::AlertQueue::new(15);
        let rules = crate::driver::PacketRules::new(Default::default(), &mut queue);
        let payload = hex::decode(data).unwrap();
        let wire = Packet { payload: &payload, ..datagram };
        let input = crate::driver::MessagePacket { packet: &wire, reverse: i % 2 != 0, firewall: None };
        assert!(!packet(&mut flow, input, true, rules, &mut stats, &mut log).unwrap());
        let parser = flow.ike.as_ref().unwrap();
        assert!(!parser.stopped && parser.transactions.is_empty());
        assert_eq!(flow.transactions, i as u64 + 1);
        assert_eq!(parser.next, flow.transactions);
    }
    assert_eq!((stats.ike_flows, stats.ike_tx, stats.ike_errors), (1, 5, 0));
    assert_eq!(log.completed, [0, 1, 2, 3, 4]);
}

const INITIATOR_SA: &str = concat!(
    "e47a591fd057587f00000000000000000110020000000000000000a80d00003c00000001000000010000003001010001",
    "000000280101000080010007800e0080800200028004000280030001800b0001000c0004000151800d0000144a131c81",
    "070358455c5728f20e95452f0d000014439b59f8ba676c4c7737ae22eab8f5820d0000147d9419a65310ca6f2c179d92",
    "15529d560000001490cb80913ebb696e086381b5ec427b1f",
);

const RESPONDER_SA: &str = concat!(
    "e47a591fd057587fa00b8ef0902bb8ec01100200000000000000006c0d00003c00000001000000010000003001010001",
    "000000280101000080010007800e0080800200028004000280030001800b0001000c000400015180000000144a131c81",
    "070358455c5728f20e95452f",
);

const INITIATOR_KEY: &str = concat!(
    "e47a591fd057587fa00b8ef0902bb8ec04100200000000000000011c0a0000843504d3d2ed14e0ca03b851a51a9da2e5",
    "a4c14c1d7ec3e1fbe950025424514b3c69ed7fbb44e09225da52d2a92604a99bf61b7beed7fbfa635e82f065f4fe7807",
    "51354dbe474c3de7207dcf69fdbbed32c1691cc149b318eee00370e65fc3069bbacfb013467173966e9d5f4bc4f3857e",
    "359bba3adbb6efeea516f3897d8534f30d00001889d7c8fbf94b515b521d5d9589c2602021e1a7090d000014afcad713",
    "68a1f1c96b8696fc775701000d00001411bdfe02d056587f2c18125972c324011400000c09002689dfd6b71214000018",
    "1574d64c0165bad16a023f038d45a07498d8d05100000018febf462f1cd75805a7baa28747e769d674f85600",
);

const RESPONDER_KEY: &str = concat!(
    "e47a591fd057587fa00b8ef0902bb8ec0410020000000000000001300a0000846d026d5616c45be05e5b898411e9f95d",
    "195cea009ad22c62bef06c571b7cfbc4792f45564ec710ac584aa18d20cbc8f5f8910666b89e4ee2f95abc0230e2cba1",
    "b88ac4bba7fcc818a986c01a4ca865a5eb82884dbec85bfd7d1a303b09894dcf2e3785fd79dba225377cf8cca009ceff",
    "bb6aa38b648c4b05404f1cfaac361aff0d00001815b688421ed5c3dd92d3b86e47a76f0d39cc09e00d00001412f5f28c",
    "457168a9702d9fe274cc01000d000014afcad71368a1f1c96b8696fc775701000d00001455cc29ed902ab8ec53b1df86",
    "7c6109291400000c09002689dfd6b71214000018febf462f1cd75805a7baa28747e769d674f85600000000181574d64c",
    "0165bad16a023f038d45a07498d8d051",
);

const ENCRYPTED: &str = concat!(
    "e47a591fd057587fa00b8ef0902bb8ec05100201000000000000006ca485a5d5868a3c925dedf2d10d5e47112bc29460",
    "18c76128ed7bb29db061fdabf79a18e75689536d27cbe0921d67f702f347ae6e79dee1094dc86a5a26448ade72830694",
    "e15dca2d9603ebc5f790473d",
);

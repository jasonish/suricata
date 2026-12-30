//! Analysis keeps declaration order for variable IDs, then counts references
//! in the final detection order, after signature revision selection.
use super::Rule;
use crate::variables::BitUse;
use indexmap::{IndexMap, IndexSet};
use serde_json::{json, Value};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(crate) enum Kind {
    FlowBit, FlowInt, FlowVar, PacketVar, AlertVar, Float, Host, Pair, Transaction, Unspecified,
}

type Registry = IndexSet<(Kind, String)>;

// All variable types share the counter. A rejected or replaced signature
// can leave an unused name behind. Ordinary inspection needs no registry.
#[derive(Clone, Default)]
pub(crate) struct Names(Option<Arc<Mutex<Registry>>>);

impl Names {
    pub(super) fn new(enabled: bool) -> Self {
        Self(enabled.then(Default::default))
    }

    pub(crate) fn register(&self, kind: Kind, name: &str) {
        if let Some(names) = &self.0 {
            names.lock().unwrap().insert((kind, name.to_owned()));
        }
    }

    pub(in crate::rules) fn bits(&self, value: &str) {
        if self.0.is_none() { return }
        if let Some((_, list)) = value.split_once(',') {
            for name in list.split('|').map(str::trim).filter(|s| !s.is_empty()) {
                self.register(Kind::FlowBit, name);
            }
        }
    }

    fn report(&self, rules: &[Rule]) -> Option<Value> {
        let names = self.0.as_ref()?.lock().unwrap();
        let mut bits: IndexMap<_, _> = names.iter().enumerate()
            .filter(|(_, (kind, _))| *kind == Kind::FlowBit)
            .map(|(i, (_, name))| (name.as_str(), Usage { id: i + 1, ..Default::default() }))
            .collect();
        if bits.is_empty() { return None }
        for rule in rules {
            rule.vars.visit_bits(|name, usage| {
                let Some(bit) = bits.get_mut(name) else { return };
                let list = match usage {
                    BitUse::Set => &mut bit.sets,
                    BitUse::Unset => &mut bit.unset,
                    BitUse::IsSet => &mut bit.isset,
                    BitUse::IsNotSet => &mut bit.isnotset,
                };
                list.push(rule.sid);
            });
        }
        let rows: Vec<_> = bits.into_iter().map(|(name, bit)| bit.row(name)).collect();
        Some(json!({"flowbits":rows}))
    }

    pub(super) fn write(&self, rules: &[Rule], dir: &Path) {
        let Some(report) = self.report(rules) else { return };
        // This supplemental report is optional, even when the log
        // directory already contains an unwritable flowbits.json.
        if let Ok(file) = std::fs::File::create(dir.join("flowbits.json")) {
            let _ = writeln!(BufWriter::new(file), "{report}");
        }
    }
}

#[derive(Default)]
struct Usage {
    id: usize,
    sets: Vec<u32>,
    unset: Vec<u32>,
    isset: Vec<u32>,
    isnotset: Vec<u32>,
}

impl Usage {
    fn row(self, name: &str) -> Value {
        let mut row = json!({"name":name, "internal_id":self.id,
            "set_cnt":self.sets.len(), "unset_cnt":self.unset.len(),
            "isset_cnt":self.isset.len(), "isnotset_cnt":self.isnotset.len()});
        for (key, list) in [("sets",self.sets), ("isset",self.isset),
                            ("isnotset",self.isnotset), ("unset",self.unset)] {
            if !list.is_empty() { row[key] = list.into(); }
        }
        row
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Catalog;

    #[test]
    fn variable_ids_and_reference_counts_use_different_orders() {
        let names = Names::new(true);
        let mut catalog = Catalog::load(&Default::default(), None).unwrap();
        catalog.names = names.clone();
        let mut compile = |text| Rule::compile_at(text, &Default::default(), Path::new("."),
                                                 true, &mut catalog).unwrap();
        let _old = compile("alert tcp any any -> any any (flowbits:set,old; sid:2; rev:1;)");
        let writer = compile("alert tcp any any -> any any (flowint:seen,+,1; flowbits:set,seen; sid:2; rev:2;)");
        let reader = compile("alert tcp any any -> any any (flowbits:isset,seen|new; flowbits:isset,seen; sid:3;)");
        let report = names.report(&[writer, reader]).unwrap();
        assert_eq!(report["flowbits"], json!([
            {"name":"old","internal_id":1,"set_cnt":0,"unset_cnt":0,"isset_cnt":0,"isnotset_cnt":0},
            {"name":"seen","internal_id":3,"set_cnt":1,"unset_cnt":0,"isset_cnt":2,"isnotset_cnt":0,
             "sets":[2],"isset":[3,3]},
            {"name":"new","internal_id":4,"set_cnt":0,"unset_cnt":0,"isset_cnt":1,"isnotset_cnt":0,
             "isset":[3]},
        ]));
    }

    #[test]
    fn omit_reports_with_no_registered_bits() {
        let names = Names::new(true);
        names.register(Kind::FlowInt, "seen");
        assert!(names.report(&[]).is_none());
        let disabled = Names::new(false);
        disabled.register(Kind::FlowBit, "seen");
        assert!(disabled.report(&[]).is_none());
    }
}

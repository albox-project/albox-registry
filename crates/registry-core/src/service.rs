use crate::{
    acl::{may_read, may_write},
    decl::DeclarationSet,
    store::{RegistryStore, StoreError},
};
use albox_ipc::{Cursor, Event, EventLog, Gap};
use serde_json::{json, Value};
use std::path::Path;
pub struct RegistryState {
    pub decls: DeclarationSet,
    pub store: RegistryStore,
    pub events: EventLog,
}
impl RegistryState {
    pub fn open(decls: DeclarationSet, db: &Path) -> Result<Self, StoreError> {
        let store = RegistryStore::open(db, &decls)?;
        let epoch = store.epoch;
        Ok(Self {
            decls,
            store,
            events: EventLog::new(epoch, 256),
        })
    }
}
pub fn handle(
    s: &mut RegistryState,
    caller: &str,
    op: &str,
    p: Value,
) -> Result<(Value, Option<Event>), (String, String)> {
    match op {
        "get" | "set" => {
            let key = p
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| ("invalid_request".into(), "missing key".into()))?
                .to_owned();
            let d = s
                .decls
                .items
                .get(&key)
                .cloned()
                .ok_or_else(|| ("unknown_key".into(), key.clone()))?;
            if op == "get" {
                if !may_read(caller, &d.property) {
                    return Err(("permission_denied".into(), key));
                }
                let e = s.store.get(&key, &d.property).map_err(as_pair)?;
                Ok((
                    json!({"key":key,"value":e.value,"revision":e.revision,"type":e.type_tag}),
                    None,
                ))
            } else {
                if !may_write(caller, &d.property) {
                    return Err(("permission_denied".into(), key));
                }
                let raw = p
                    .get("value")
                    .cloned()
                    .ok_or_else(|| ("invalid_request".into(), "missing value".into()))?;
                let v = d
                    .property
                    .coerce(raw)
                    .ok_or_else(|| ("invalid_value".into(), key.clone()))?;
                let e = s
                    .store
                    .set(&key, &d.property, v, caller == albox_ipc::broker::ROOT_ID)
                    .map_err(as_pair)?;
                let event = s
                    .events
                    .push(json!({"key":key,"value":e.value,"revision":e.revision}));
                Ok((
                    json!({"key":key,"value":e.value,"revision":e.revision}),
                    Some(event),
                ))
            }
        }
        "list" => {
            let mut rows = Vec::new();
            for (k, d) in &s.decls.items {
                if may_read(caller, &d.property) {
                    match s.store.get(k,&d.property){Ok(e)=>rows.push(json!({"key":k,"value":e.value,"revision":e.revision,"type":e.type_tag})),Err(e)=>rows.push(json!({"key":k,"error":e.code}))}
                }
            }
            Ok((json!({"keys":rows}), None))
        }
        _ => Err(("unknown_op".into(), op.into())),
    }
}
fn as_pair(e: StoreError) -> (String, String) {
    (e.code.into(), e.message)
}
pub fn snapshot(s: &RegistryState, keys: &[String]) -> Result<Value, (String, String)> {
    let mut rows = Vec::new();
    for k in keys {
        let d = s
            .decls
            .items
            .get(k)
            .ok_or_else(|| ("unknown_key".into(), k.clone()))?;
        let e = s.store.get(k, &d.property).map_err(as_pair)?;
        rows.push(json!({"key":k,"value":e.value,"revision":e.revision,"type":e.type_tag}));
    }
    let h = s.events.head();
    Ok(json!({"snapshot":rows,"epoch":h.epoch,"seq":h.seq}))
}
pub fn events_for(
    log: &EventLog,
    epoch: u64,
    seq: u64,
    keys: &[String],
) -> Result<Vec<Value>, Gap> {
    log.since(Cursor { epoch, seq }).map(|events| {
        events
            .into_iter()
            .filter(|e| keys.iter().any(|k| e.data["key"] == *k))
            .map(|e| json!({"epoch":e.epoch,"seq":e.seq,"data":e.data}))
            .collect()
    })
}

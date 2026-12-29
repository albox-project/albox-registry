use crate::{
    acl::{may_read, may_write},
    decl::DeclarationSet,
    store::{RegistryStore, StoreError},
};
use albox_ipc::{Cursor, Event, EventLog, Gap};
use albox_registry_api::{
    ChangedData, ChangedEvent, GetPayload, GetReply, ListReply, ListReplyKeysItem, RegistryOp,
    SetReply, SubscribeReply, SubscribeReplySnapshotItem,
};
use serde_json::Value;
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
    let Some(op) = RegistryOp::parse(op) else {
        return Err(("unknown_op".into(), op.into()));
    };
    match op {
        RegistryOp::Get => {
            if !p.is_object() {
                return Err(("invalid_request".into(), "missing key".into()));
            }
            let payload: GetPayload = serde_json::from_value(p)
                .map_err(|_| ("invalid_request".into(), "missing key".into()))?;
            let key = payload.key;
            let d = s
                .decls
                .items
                .get(&key)
                .cloned()
                .ok_or_else(|| ("unknown_key".into(), key.clone()))?;
            if !may_read(caller, &d.property) {
                return Err(("permission_denied".into(), key));
            }
            let e = s.store.get(&key, &d.property).map_err(as_pair)?;
            let reply = GetReply {
                key,
                value: e.value,
                revision: e.revision,
                r#type: e.type_tag,
            };
            Ok((
                serde_json::to_value(&reply).expect("generated get reply serializes"),
                None,
            ))
        }
        RegistryOp::Set => {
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
            let data = ChangedData {
                key: key.clone(),
                value: e.value.clone(),
                revision: e.revision,
            };
            let event = s
                .events
                .push(serde_json::to_value(&data).expect("generated changed data serializes"));
            let reply = SetReply {
                key,
                value: e.value,
                revision: e.revision,
            };
            Ok((
                serde_json::to_value(&reply).expect("generated set reply serializes"),
                Some(event),
            ))
        }
        RegistryOp::List => {
            let mut rows = Vec::new();
            for (k, d) in &s.decls.items {
                if may_read(caller, &d.property) {
                    match s.store.get(k, &d.property) {
                        Ok(e) => rows.push(ListReplyKeysItem {
                            key: k.clone(),
                            value: Some(e.value),
                            revision: Some(e.revision),
                            r#type: Some(e.type_tag),
                            error: None,
                        }),
                        Err(e) => rows.push(ListReplyKeysItem {
                            key: k.clone(),
                            value: None,
                            revision: None,
                            r#type: None,
                            error: Some(e.code.into()),
                        }),
                    }
                }
            }
            let reply = ListReply { keys: rows };
            Ok((
                serde_json::to_value(&reply).expect("generated list reply serializes"),
                None,
            ))
        }
        RegistryOp::Subscribe | RegistryOp::Unsubscribe => {
            Err(("unknown_op".into(), op.as_str().into()))
        }
    }
}
fn as_pair(e: StoreError) -> (String, String) {
    (e.code.into(), e.message)
}
pub fn snapshot(s: &RegistryState, keys: &[String]) -> Result<SubscribeReply, (String, String)> {
    let mut rows = Vec::new();
    for k in keys {
        let d = s
            .decls
            .items
            .get(k)
            .ok_or_else(|| ("unknown_key".into(), k.clone()))?;
        let e = s.store.get(k, &d.property).map_err(as_pair)?;
        rows.push(SubscribeReplySnapshotItem {
            key: k.clone(),
            value: e.value,
            revision: e.revision,
            r#type: e.type_tag,
        });
    }
    let h = s.events.head();
    Ok(SubscribeReply {
        snapshot: rows,
        epoch: h.epoch,
        seq: h.seq,
        gap: false,
    })
}
pub fn events_for(
    log: &EventLog,
    epoch: u64,
    seq: u64,
    keys: &[String],
) -> Result<Vec<ChangedEvent>, Gap> {
    log.since(Cursor { epoch, seq }).map(|events| {
        events
            .into_iter()
            .filter(|e| keys.iter().any(|k| e.data["key"] == *k))
            .map(|e| ChangedEvent {
                epoch: e.epoch,
                seq: e.seq,
                data: serde_json::from_value(e.data).expect("stored changed data deserializes"),
            })
            .collect()
    })
}

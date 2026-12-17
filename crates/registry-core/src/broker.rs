use crate::{
    acl::{authorize, Dispatcher, IdentityLookup, ProcStat, ProcStatReader},
    decl::DeclarationSet,
    store::{RegistryStore, StoreError},
};
use albox_ipc::{Cursor, EventLog};
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
pub struct RegistryState {
    pub decls: DeclarationSet,
    pub store: RegistryStore,
    pub events: EventLog,
    pub dispatcher: std::path::PathBuf,
}
impl RegistryState {
    pub fn open(
        decls: DeclarationSet,
        db: &Path,
        dispatcher: std::path::PathBuf,
    ) -> Result<Self, StoreError> {
        let store = RegistryStore::open(db, &decls)?;
        let epoch = store.epoch;
        Ok(Self {
            decls,
            store,
            events: EventLog::new(epoch, 256),
            dispatcher,
        })
    }
}
pub type Shared = Arc<Mutex<RegistryState>>;
pub fn handle(
    state: &Shared,
    uid: u32,
    pid: i32,
    op: &str,
    payload: Value,
) -> Result<Value, (String, String)> {
    let mut s = state
        .lock()
        .map_err(|_| ("registry_locked".into(), "state mutex poisoned".into()))?;
    if !matches!(uid, 0 | 1500 | 1501) {
        return Err(("permission_denied".into(), "peer uid denied".into()));
    }
    if op == "get" || op == "set" {
        let key = payload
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
        if uid == 1500 {
            let lookup = Dispatcher {
                socket: s.dispatcher.clone(),
            };
            let i = lookup
                .identify(pid)
                .map_err(|e| ("permission_denied".into(), e))?;
            if ProcStat
                .start_time(pid)
                .map_err(|e| ("permission_denied".into(), e))?
                != i.start_time
            {
                return Err((
                    "permission_denied".into(),
                    "process identity changed".into(),
                ));
            }
            if !acl_list(&i, op, &key) || op == "set" && d.property.write_access == "root" {
                return Err(("permission_denied".into(), "preference denied".into()));
            }
        }
        let lookup = Dispatcher {
            socket: s.dispatcher.clone(),
        };
        if uid != 1500 {
            authorize(
                uid,
                pid,
                op,
                &key,
                d.property.write_access == "root",
                &lookup,
                &ProcStat,
            )
            .map_err(|e| ("permission_denied".into(), e))?
        };
        if op == "get" {
            let e = s.store.get(&key, &d.property).map_err(as_pair)?;
            return Ok(json!({"key":key,"value":e.value,"revision":e.revision,"type":e.type_tag}));
        }
        let value = payload
            .get("value")
            .cloned()
            .ok_or_else(|| ("invalid_request".into(), "missing value".into()))?;
        let e = s
            .store
            .set(&key, &d.property, value, uid == 0)
            .map_err(as_pair)?;
        let _ = s
            .events
            .push(json!({"key":key,"value":e.value,"revision":e.revision}));
        return Ok(json!({"key":key,"value":e.value,"revision":e.revision}));
    }
    Err(("unknown_op".into(), "unsupported operation".into()))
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
pub fn catchup(log: &EventLog, epoch: u64, seq: u64) -> Result<Vec<Value>, bool> {
    log.since(Cursor { epoch, seq })
        .map(|ev| {
            ev.into_iter()
                .map(|x| json!({"epoch":x.epoch,"seq":x.seq,"data":x.data}))
                .collect()
        })
        .map_err(|_| true)
}

fn acl_list(i: &crate::acl::Identity, op: &str, key: &str) -> bool {
    let list = match op {
        "get" => &i.read,
        "set" => &i.write,
        _ => &i.subscribe,
    };
    list.iter().any(|x| {
        x == "*"
            || x == key
            || x.strip_suffix(".*")
                .is_some_and(|p| key.starts_with(&format!("{p}.")))
    })
}

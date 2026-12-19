use albox_ipc::{BusClient, Error, Kind};
use registry_core::{
    acl::may_read,
    decl::validate_declarations,
    service::{self, RegistryState},
    store::StoreError,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::PathBuf, time::Duration};
pub struct Config {
    pub decl_dir: PathBuf,
    pub db: PathBuf,
    pub bus: PathBuf,
    pub allow_nonroot_owner: bool,
}
pub fn serve(cfg: Config) -> Result<(), String> {
    let initial = validate_declarations(&cfg.decl_dir, cfg.allow_nonroot_owner)
        .map_err(|e| e.to_string())
        .and_then(|d| RegistryState::open(d, &cfg.db).map_err(|e| e.to_string()));
    let mut client = BusClient::connect(
        &cfg.bus,
        "com.albox.system.registry",
        Duration::from_secs(10),
    )
    .map_err(|e| e.to_string())?;
    let mut subs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut startup_error = None;
    let mut state = match initial {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("registry startup degraded: {e}");
            startup_error = Some(e);
            None
        }
    };
    loop {
        let req = match client.recv(Duration::from_secs(1)) {
            Ok(m) => m,
            Err(Error::Timeout) => continue,
            Err(e) => return Err(format!("broker closed: {e}")),
        };
        if req.kind != Kind::Request {
            continue;
        }
        let Some(caller) = req.from.as_deref() else {
            client
                .reply_error(&req, "permission_denied", "request has no caller")
                .map_err(|e| e.to_string())?;
            continue;
        };
        if state.is_none() {
            let msg = startup_error
                .as_deref()
                .unwrap_or("registry startup failed");
            let code = msg.split(':').next().unwrap_or("registry_corrupt");
            client
                .reply_error(&req, code, msg)
                .map_err(|e| e.to_string())?;
            continue;
        }
        if req.op == "subscribe" {
            let s = state.as_ref().unwrap();
            let keys: Vec<String> = match req
                .payload
                .get("keys")
                .and_then(Value::as_array)
                .and_then(|a| a.iter().map(|x| x.as_str().map(str::to_owned)).collect())
            {
                Some(x) => x,
                None => {
                    client
                        .reply_error(&req, "invalid_request", "missing keys")
                        .map_err(|e| e.to_string())?;
                    continue;
                }
            };
            let mut denied = None;
            for k in &keys {
                match s.decls.items.get(k) {
                    None => {
                        denied = Some(("unknown_key", "unknown key"));
                        break;
                    }
                    Some(d) if !may_read(caller, &d.property) => {
                        denied = Some(("permission_denied", "read denied"));
                        break;
                    }
                    _ => {}
                }
            }
            if let Some((c, m)) = denied {
                client.reply_error(&req, c, m).map_err(|e| e.to_string())?;
                continue;
            }
            if !subs.contains_key(caller) && subs.len() >= 64 {
                client
                    .reply_error(&req, "too_many_subscribers", "subscriber limit reached")
                    .map_err(|e| e.to_string())?;
                continue;
            }
            let snapshot = match service::snapshot(s, &keys) {
                Ok(x) => x,
                Err((c, m)) => {
                    client
                        .reply_error(&req, &c, &m)
                        .map_err(|e| e.to_string())?;
                    continue;
                }
            };
            let mut catch = Vec::new();
            let mut gap = false;
            if let (Some(epoch), Some(seq)) = (
                req.payload["epoch"].as_u64(),
                req.payload["after_seq"].as_u64(),
            ) {
                match service::events_for(&s.events, epoch, seq, &keys) {
                    Ok(v) => catch = v,
                    Err(_) => gap = true,
                }
            }
            let mut reply = snapshot;
            reply["gap"] = json!(gap);
            client.reply(&req, reply).map_err(|e| e.to_string())?;
            subs.insert(caller.to_owned(), keys);
            for ev in catch {
                client
                    .send_event(caller, "changed", ev)
                    .map_err(|e| e.to_string())?
            }
            continue;
        }
        if req.op == "unsubscribe" {
            subs.remove(caller);
            client.reply(&req, json!({})).map_err(|e| e.to_string())?;
            continue;
        }
        let result = {
            let s = state.as_mut().unwrap();
            service::handle(s, caller, &req.op, req.payload.clone())
        };
        let (reply, event) = match result {
            Ok(v) => v,
            Err((c, m)) => {
                client
                    .reply_error(&req, &c, &m)
                    .map_err(|e| e.to_string())?;
                continue;
            }
        };
        client.reply(&req, reply).map_err(|e| e.to_string())?;
        if let Some(event) = event {
            for (id, keys) in &subs {
                if keys.iter().any(|k| event.data["key"] == *k) {
                    let payload = json!({"epoch":event.epoch,"seq":event.seq,"data":event.data});
                    client
                        .send_event(id, "changed", payload)
                        .map_err(|e| e.to_string())?
                }
            }
        }
    }
}
#[allow(dead_code)]
fn _store_code(e: StoreError) -> String {
    e.code.into()
}

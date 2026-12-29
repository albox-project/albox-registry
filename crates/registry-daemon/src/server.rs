use albox_ipc::{BusClient, Error, Kind};
use albox_registry_api::{
    parse_request, send_changed, ChangedEvent, RegistryOp, RegistryRequest, UnsubscribeReply,
};
use registry_core::{
    acl::may_read,
    decl::validate_declarations,
    service::{self, RegistryState},
    store::StoreError,
};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf, time::Duration};
pub struct Config {
    pub decl_dir: PathBuf,
    pub db: PathBuf,
    pub bus: PathBuf,
    pub allow_nonroot_owner: bool,
    pub broker_uid: u32,
}
pub fn serve(cfg: Config) -> Result<(), String> {
    let initial = validate_declarations(&cfg.decl_dir, cfg.allow_nonroot_owner)
        .map_err(|e| e.to_string())
        .and_then(|d| RegistryState::open(d, &cfg.db).map_err(|e| e.to_string()));
    let mut client = BusClient::connect(
        &cfg.bus,
        "com.albox.system.registry",
        Duration::from_secs(10),
        cfg.broker_uid,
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
        let Some(op) = RegistryOp::parse(&req.op) else {
            client
                .reply_error(&req, "unknown_op", &req.op)
                .map_err(|e| e.to_string())?;
            continue;
        };
        match op {
            RegistryOp::Subscribe => {
                let s = state.as_ref().unwrap();
                let payload = match parse_request(&req) {
                    Ok(RegistryRequest::Subscribe(p)) => p,
                    _ => {
                        client
                            .reply_error(&req, "invalid_request", "missing keys")
                            .map_err(|e| e.to_string())?;
                        continue;
                    }
                };
                let keys = payload.keys;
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
                let mut reply = match service::snapshot(s, &keys) {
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
                    payload.epoch.as_ref().and_then(Value::as_u64),
                    payload.after_seq.as_ref().and_then(Value::as_u64),
                ) {
                    match service::events_for(&s.events, epoch, seq, &keys) {
                        Ok(v) => catch = v,
                        Err(_) => gap = true,
                    }
                }
                reply.gap = gap;
                client
                    .reply(
                        &req,
                        serde_json::to_value(&reply).expect("generated subscribe reply serializes"),
                    )
                    .map_err(|e| e.to_string())?;
                subs.insert(caller.to_owned(), keys);
                for ev in catch {
                    send_changed(&mut client, caller, &ev).map_err(|e| e.to_string())?
                }
            }
            RegistryOp::Unsubscribe => {
                subs.remove(caller);
                client
                    .reply(
                        &req,
                        serde_json::to_value(UnsubscribeReply {})
                            .expect("generated unsubscribe reply serializes"),
                    )
                    .map_err(|e| e.to_string())?;
            }
            RegistryOp::Get | RegistryOp::Set | RegistryOp::List => {
                let result = {
                    let s = state.as_mut().unwrap();
                    service::handle(s, caller, op.as_str(), req.payload.clone())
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
                    let changed = ChangedEvent {
                        epoch: event.epoch,
                        seq: event.seq,
                        data: serde_json::from_value(event.data.clone())
                            .expect("emitted changed data deserializes"),
                    };
                    for (id, keys) in &subs {
                        if keys.iter().any(|k| event.data["key"] == *k) {
                            send_changed(&mut client, id, &changed).map_err(|e| e.to_string())?
                        }
                    }
                }
            }
        }
    }
}
#[allow(dead_code)]
fn _store_code(e: StoreError) -> String {
    e.code.into()
}

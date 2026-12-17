use albox_ipc::{Connection, Server};
use registry_core::{
    broker::{self, Shared},
    decl::validate_declarations,
};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::PathBuf,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

pub struct Config {
    pub decl_dir: PathBuf,
    pub db: PathBuf,
    pub socket: PathBuf,
    pub dispatcher: PathBuf,
}
pub fn serve(cfg: Config) -> Result<(), String> {
    let result = validate_declarations(&cfg.decl_dir, false)
        .map_err(|e| e.to_string())
        .and_then(|d| {
            broker::RegistryState::open(d, &cfg.db, cfg.dispatcher.clone())
                .map_err(|e| e.to_string())
        });
    let shared: Shared = match result {
        Ok(s) => Arc::new(Mutex::new(s)),
        Err(e) => {
            eprintln!("registry startup degraded: {e}");
            return serve_degraded(cfg.socket, e);
        }
    };
    if let Some(p) = cfg.socket.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?
    }
    if cfg.socket.exists() {
        let m = fs::symlink_metadata(&cfg.socket).map_err(|e| e.to_string())?;
        if m.file_type().is_socket() {
            fs::remove_file(&cfg.socket).map_err(|e| e.to_string())?
        } else {
            return Err("socket path exists and is not a socket".into());
        }
    }
    let server = Server::bind(&cfg.socket, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    fs::set_permissions(&cfg.socket, fs::Permissions::from_mode(0o666))
        .map_err(|e| e.to_string())?;
    loop {
        match server.accept(Duration::from_secs(1)) {
            Ok(conn) => {
                let state = shared.clone();
                thread::spawn(move || serve_connection(conn, state));
            }
            Err(_) => continue,
        }
    }
}
fn serve_degraded(socket: PathBuf, error: String) -> Result<(), String> {
    if let Some(p) = socket.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?
    }
    if socket.exists() {
        let m = fs::symlink_metadata(&socket).map_err(|e| e.to_string())?;
        if m.file_type().is_socket() {
            fs::remove_file(&socket).map_err(|e| e.to_string())?
        } else {
            return Err("socket path exists and is not a socket".into());
        }
    }
    let server = Server::bind(&socket, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).map_err(|e| e.to_string())?;
    loop {
        if let Ok(c) = server.accept(Duration::from_secs(1)) {
            if let Ok(r) = c.receive() {
                let code = error.split(":").next().unwrap_or("registry_corrupt");
                let _ = c.reply_error(r.message.id, &r.message.op, code, &error);
            }
        }
    }
}
pub fn serve_connection(c: Connection, state: Shared) {
    serve_connection_as(c, state, None)
}
#[doc(hidden)]
pub fn serve_connection_as(c: Connection, state: Shared, test_uid: Option<u32>) {
    let peer = c.peer();
    let uid = test_uid.unwrap_or(peer.uid);
    loop {
        let r = match c.receive() {
            Ok(x) => x,
            Err(_) => return,
        };
        if r.message.op == "subscribe" {
            if subscribe(&c, &state, uid, peer.pid, r.message.id, &r.message.payload).is_err() {
                return;
            }
            continue;
        }
        match broker::handle(&state, uid, peer.pid, &r.message.op, r.message.payload) {
            Ok(v) => {
                if c.reply(r.message.id, &r.message.op, v, None).is_err() {
                    return;
                }
            }
            Err((code, msg)) => {
                if c.reply_error(r.message.id, &r.message.op, &code, &msg)
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}
fn subscribe(
    c: &Connection,
    state: &Shared,
    uid: u32,
    pid: i32,
    id: u64,
    p: &Value,
) -> Result<(), String> {
    let keys: Vec<String> = p
        .get("keys")
        .and_then(Value::as_array)
        .ok_or("missing keys")?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or("invalid key"))
        .collect::<Result<_, _>>()?;
    let (initial, epoch, mut seq, prior, gap) = {
        let s = state.lock().map_err(|_| "state lock")?;
        if !matches!(uid, 0 | 1500 | 1501) {
            c.reply_error(id, "subscribe", "permission_denied", "peer uid denied")
                .ok();
            return Err("uid".into());
        }
        for k in &keys {
            let d = match s.decls.items.get(k) {
                Some(d) => d,
                None => {
                    c.reply_error(id, "subscribe", "unknown_key", k).ok();
                    return Err("unknown".into());
                }
            };
            let lookup = registry_core::acl::Dispatcher {
                socket: s.dispatcher.clone(),
            };
            if let Err(e) = registry_core::acl::authorize(
                uid,
                pid,
                "subscribe",
                k,
                d.property.write_access == "root",
                &lookup,
                &registry_core::acl::ProcStat,
            ) {
                c.reply_error(id, "subscribe", "permission_denied", &e).ok();
                return Err(e);
            }
        }
        let initial = match broker::snapshot(&s, &keys) {
            Ok(v) => v,
            Err((code, msg)) => {
                let _ = c.reply_error(id, "subscribe", &code, &msg);
                return Err(msg);
            }
        };
        let head = s.events.head();
        let mut gap = false;
        let mut prior = Vec::new();
        if let (Some(e), Some(q)) = (
            p.get("epoch").and_then(Value::as_u64),
            p.get("after_seq").and_then(Value::as_u64),
        ) {
            match broker::catchup(&s.events, e, q) {
                Ok(v) => {
                    prior = v;
                }
                Err(_) => gap = true,
            }
        }
        (initial, head.epoch, head.seq, prior, gap)
    };
    let mut reply = initial;
    reply["gap"] = json!(gap);
    if c.reply(id, "subscribe", reply, None).is_err() {
        return Err("reply failed".into());
    }
    for ev in prior {
        if keys.iter().any(|k| ev["data"]["key"] == *k) {
            let _ = c.send_event("changed", ev);
        }
    }
    loop {
        thread::sleep(Duration::from_millis(100));
        let (cur_epoch, cur_seq, events, gap) = {
            let s = match state.lock() {
                Ok(x) => x,
                Err(_) => return Err("state lock".into()),
            };
            let h = s.events.head();
            if h.epoch != epoch {
                return {
                    let _ = c.send_event("gap", json!({"epoch":h.epoch,"seq":h.seq}));
                    Ok(())
                };
            }
            if h.seq <= seq {
                continue;
            }
            match broker::catchup(&s.events, epoch, seq) {
                Ok(ev) => (h.epoch, h.seq, ev, false),
                Err(_) => (h.epoch, h.seq, Vec::new(), true),
            }
        };
        if gap {
            let _ = c.send_event("gap", json!({"epoch":cur_epoch,"seq":cur_seq}));
            return Ok(());
        }
        for ev in events {
            if keys.iter().any(|k| ev["data"]["key"] == *k) {
                if c.send_event("changed", ev.clone()).is_err() {
                    return Err("event send failed".into());
                }
            }
        }
        seq = cur_seq;
    }
}

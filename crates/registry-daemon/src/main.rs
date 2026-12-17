mod server;
use albox_ipc::Client;
use registry_core::decl::check_path;
use serde_json::{json, Value};
use std::{path::PathBuf, time::Duration};
fn main() {
    if let Err(e) = run() {
        eprintln!("albox-registry: {e}");
        std::process::exit(1)
    }
}
fn run() -> Result<(), String> {
    let mut a = std::env::args().skip(1);
    let cmd = a.next().ok_or("expected serve, check, get, or set")?;
    match cmd.as_str() {
        "check" => {
            let mut allow = false;
            let mut dir = None;
            for x in a {
                if x == "--allow-nonroot-owner" {
                    allow = true
                } else {
                    dir = Some(PathBuf::from(x))
                }
            }
            let d = dir.ok_or("check requires directory")?;
            check_path(&d, allow).map_err(|e| e.to_string())?;
            println!("REGISTRY_DECL_VALIDATION PASS");
            Ok(())
        }
        "serve" => {
            let mut cfg = server::Config {
                decl_dir: "/etc/albox-preference".into(),
                db: "/mnt/data/albox/registry/registry.db".into(),
                socket: "/run/albox/registry.sock".into(),
                dispatcher: "/run/albox/dispatcher.sock".into(),
            };
            while let Some(x) = a.next() {
                let v = PathBuf::from(a.next().ok_or(format!("missing value for {x}"))?);
                match x.as_str() {
                    "--decl-dir" => cfg.decl_dir = v,
                    "--db" => cfg.db = v,
                    "--socket" => cfg.socket = v,
                    "--dispatcher-socket" => cfg.dispatcher = v,
                    _ => return Err(format!("unknown option {x}")),
                }
            }
            server::serve(cfg)
        }
        "get" | "set" => {
            let mut socket = PathBuf::from("/run/albox/registry.sock");
            let mut rest = Vec::new();
            while let Some(x) = a.next() {
                if x == "--socket" {
                    socket = PathBuf::from(a.next().ok_or("missing socket")?)
                } else {
                    rest.push(x)
                }
            }
            let key = rest.first().ok_or("missing key")?;
            let payload = if cmd == "get" {
                json!({"key":key})
            } else {
                let raw = rest.get(1).ok_or("missing value")?;
                let value = serde_json::from_str::<Value>(raw)
                    .unwrap_or_else(|_| Value::String(raw.clone()));
                json!({"key":key,"value":value})
            };
            let mut c =
                Client::connect(socket, Duration::from_secs(5)).map_err(|e| e.to_string())?;
            let r = c.request(&cmd, payload).map_err(|e| e.to_string())?;
            println!("{}", r.message.payload);
            Ok(())
        }
        _ => Err(format!("unknown command {cmd}")),
    }
}

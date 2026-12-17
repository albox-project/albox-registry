use albox_ipc::Client;
use serde_json::{json, Value};
use std::{fs, path::Path};
#[derive(Debug, Clone)]
pub struct Identity {
    pub app_id: String,
    pub start_time: u64,
    pub read: Vec<String>,
    pub write: Vec<String>,
    pub subscribe: Vec<String>,
}
pub trait IdentityLookup {
    fn identify(&self, pid: i32) -> Result<Identity, String>;
}
pub trait ProcStatReader {
    fn start_time(&self, pid: i32) -> Result<u64, String>;
}
pub struct ProcStat;
impl ProcStatReader for ProcStat {
    fn start_time(&self, pid: i32) -> Result<u64, String> {
        let s = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|e| e.to_string())?;
        let tail = s.rsplit_once(')').ok_or("bad proc stat")?.1;
        tail.split_whitespace()
            .nth(19)
            .ok_or("missing start time")?
            .parse()
            .map_err(|e: std::num::ParseIntError| e.to_string())
    }
}
pub struct Dispatcher {
    pub socket: std::path::PathBuf,
}
impl IdentityLookup for Dispatcher {
    fn identify(&self, pid: i32) -> Result<Identity, String> {
        let mut c = Client::connect(&self.socket, std::time::Duration::from_millis(500))
            .map_err(|e| e.to_string())?;
        let r = c
            .request("identify_pid", json!({"pid":pid}))
            .map_err(|e| e.to_string())?;
        let p = r.message.payload;
        let prefs = &p["preferences"];
        Ok(Identity {
            app_id: p["app_id"].as_str().ok_or("missing app_id")?.into(),
            start_time: p["start_time"].as_u64().ok_or("missing start_time")?,
            read: strings(&prefs["read"])?,
            write: strings(&prefs["write"])?,
            subscribe: strings(&prefs["subscribe"])?,
        })
    }
}
fn strings(v: &Value) -> Result<Vec<String>, String> {
    v.as_array()
        .ok_or("missing preference list")?
        .iter()
        .map(|x| {
            x.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "invalid preference".into())
        })
        .collect()
}
pub fn authorize(
    uid: u32,
    pid: i32,
    op: &str,
    key: &str,
    write_root: bool,
    lookup: &impl IdentityLookup,
    procstat: &impl ProcStatReader,
) -> Result<(), String> {
    match uid {
        0 => Ok(()),
        1501 => {
            if op == "set" {
                Err("permission_denied".into())
            } else {
                Ok(())
            }
        }
        1500 => {
            let i = lookup.identify(pid)?;
            if procstat.start_time(pid)? != i.start_time {
                return Err("permission_denied".into());
            }
            let list = match op {
                "get" => &i.read,
                "set" => &i.write,
                _ => &i.subscribe,
            };
            if op == "set" && write_root || !matches_key(list, key) {
                Err("permission_denied".into())
            } else {
                Ok(())
            }
        }
        _ => Err("permission_denied".into()),
    }
}
fn matches_key(list: &[String], key: &str) -> bool {
    list.iter().any(|x| {
        x == "*"
            || x == key
            || x.strip_suffix(".*")
                .is_some_and(|p| key.starts_with(&format!("{p}.")))
    })
}
pub fn allowed(
    uid: u32,
    op: &str,
    key: &str,
    write_root: bool,
    identity: Option<&Identity>,
) -> Result<(), String> {
    match uid {
        0 => Ok(()),
        1501 => {
            if op == "set" {
                Err("permission_denied".into())
            } else {
                Ok(())
            }
        }
        1500 => {
            let i = identity.ok_or("permission_denied")?;
            let list = match op {
                "get" => &i.read,
                "set" => &i.write,
                _ => &i.subscribe,
            };
            if op == "set" && write_root || !matches_key(list, key) {
                Err("permission_denied".into())
            } else {
                Ok(())
            }
        }
        _ => Err("permission_denied".into()),
    }
}
pub fn verify_start_time(
    pid: i32,
    expected: u64,
    reader: &impl ProcStatReader,
) -> Result<(), String> {
    if reader.start_time(pid)? == expected {
        Ok(())
    } else {
        Err("permission_denied".into())
    }
}
pub fn dispatcher_socket() -> &'static Path {
    Path::new("/run/albox/dispatcher.sock")
}

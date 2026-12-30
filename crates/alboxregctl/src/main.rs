use albox_ipc::{BusClient, Error};
use albox_registry_api::{GetPayload, ListPayload, RegistryClient, SetPayload};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

const DEFAULT_BUS: &str = "/run/albox/ipc-broker.sock";
const CONNECT_WAIT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const USAGE: &str =
    "Usage: alboxregctl [--bus PATH] [--broker-uid UID] [--json] (get KEY | set KEY VALUE | list)";

#[derive(Debug, PartialEq, Eq)]
enum Cmd {
    Get(String),
    Set(String, String),
    List,
}
#[derive(Debug)]
struct Args {
    bus: PathBuf,
    broker_uid: Option<u32>,
    json: bool,
    cmd: Cmd,
}

fn hello_id(euid: u32) -> &'static str {
    if euid == 0 {
        "root"
    } else {
        "com.albox.system.alboxregctl"
    }
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut args = args.into_iter().peekable();
    let mut bus = PathBuf::from(DEFAULT_BUS);
    let mut broker_uid = None;
    let mut as_json = false;
    let mut positional = Vec::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bus" => bus = PathBuf::from(args.next().ok_or("missing path after --bus")?),
            "--broker-uid" => {
                let raw = args.next().ok_or("missing uid after --broker-uid")?;
                let uid = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --broker-uid value {raw}"))?;
                broker_uid = Some(uid);
            }
            "--json" => as_json = true,
            "--help" => return Err("help".into()),
            x if x.starts_with('-') => return Err(format!("unknown option {x}")),
            _ => positional.push(arg),
        }
    }
    let cmd = match positional.as_slice() {
        [op, key] if op == "get" => Cmd::Get(key.clone()),
        [op, key, val] if op == "set" => Cmd::Set(key.clone(), val.clone()),
        [op] if op == "list" => Cmd::List,
        [op, ..] if op != "get" && op != "set" && op != "list" => {
            return Err(format!("unknown command {op}"));
        }
        _ => return Err("missing or extra positional arguments".into()),
    };
    Ok(Args {
        bus,
        broker_uid,
        json: as_json,
        cmd,
    })
}

fn classify(err: Error, connecting: bool) -> (String, u8, String) {
    let reason = err.to_string();
    match err {
        Error::Remote { code, message } => {
            let exit = if connecting || code == "target_unavailable" {
                3
            } else {
                1
            };
            (code, exit, message)
        }
        Error::Timeout => ("timeout".into(), 3, "operation timed out".into()),
        Error::UnexpectedPeerUid { .. } => ("unexpected_peer_uid".into(), 3, reason),
        Error::Io(_) if connecting => ("bus_unreachable".into(), 3, reason),
        Error::Closed | Error::Io(_) => ("bus_closed".into(), 3, reason),
        _ => ("bus_closed".into(), 3, reason),
    }
}

fn print_failure(as_json: bool, code: &str, reason: &str) {
    if as_json {
        println!("{}", json!({"code":code,"reason":reason}));
    } else {
        println!("FAILED {code}: {reason}");
    }
}

fn value_text(v: &Value) -> String {
    v.as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| v.to_string())
}

fn resolve_broker_uid(override_uid: Option<u32>, path: &Path) -> Result<u32, (String, u8, String)> {
    match override_uid {
        Some(uid) => Ok(uid),
        None => albox_ipc::broker::read_broker_uid(path, 0).map_err(|e| {
            (
                "broker_uid_unavailable".into(),
                3,
                format!("broker uid: {e}"),
            )
        }),
    }
}

fn run() -> u8 {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(args) => args,
        Err(msg) if msg == "help" => {
            println!("{USAGE}");
            return 0;
        }
        Err(msg) => {
            eprintln!("FAILED usage: {msg}\n{USAGE}");
            return 2;
        }
    };
    let broker_uid = match resolve_broker_uid(
        args.broker_uid,
        Path::new(albox_ipc::broker::BROKER_UID_FILE),
    ) {
        Ok(uid) => uid,
        Err((code, exit, reason)) => {
            print_failure(args.json, &code, &reason);
            return exit;
        }
    };
    let mut client = match BusClient::connect(
        &args.bus,
        hello_id(unsafe { libc::geteuid() }),
        CONNECT_WAIT,
        broker_uid,
    ) {
        Ok(c) => c,
        Err(e) => {
            let (code, exit, reason) = classify(e, true);
            print_failure(args.json, &code, &reason);
            return exit;
        }
    };
    let mut reg = RegistryClient::new(&mut client);
    match args.cmd {
        Cmd::Get(key) => {
            let reply = match reg.get(&GetPayload { key: key.clone() }, REQUEST_TIMEOUT) {
                Ok(r) => r,
                Err(e) => {
                    let (code, exit, reason) = classify(e, false);
                    print_failure(args.json, &code, &reason);
                    return exit;
                }
            };
            if args.json {
                println!(
                    "{}",
                    serde_json::to_value(&reply).expect("generated get reply serializes")
                );
            } else {
                println!("OK {key} = {}", value_text(&reply.value));
            }
            0
        }
        Cmd::Set(key, value) => {
            let reply = match reg.set(
                &SetPayload {
                    key: key.clone(),
                    value: Value::String(value),
                },
                REQUEST_TIMEOUT,
            ) {
                Ok(r) => r,
                Err(e) => {
                    let (code, exit, reason) = classify(e, false);
                    print_failure(args.json, &code, &reason);
                    return exit;
                }
            };
            if args.json {
                println!(
                    "{}",
                    serde_json::to_value(&reply).expect("generated set reply serializes")
                );
            } else {
                println!("OK {key} = {}", value_text(&reply.value));
            }
            0
        }
        Cmd::List => {
            let reply = match reg.list(&ListPayload {}, REQUEST_TIMEOUT) {
                Ok(r) => r,
                Err(e) => {
                    let (code, exit, reason) = classify(e, false);
                    print_failure(args.json, &code, &reason);
                    return exit;
                }
            };
            let failed_rows = reply.keys.iter().any(|r| r.error.is_some());
            if args.json {
                println!(
                    "{}",
                    serde_json::to_value(&reply).expect("generated list reply serializes")
                );
                return if failed_rows { 1 } else { 0 };
            }
            let mut exit = 0;
            for row in &reply.keys {
                if let Some(error) = row.error.as_deref() {
                    println!("FAILED {error}: {}", row.key);
                    exit = 1;
                } else {
                    println!(
                        "OK {} = {}",
                        row.key,
                        value_text(row.value.as_ref().unwrap_or(&Value::Null))
                    );
                }
            }
            exit
        }
    }
}

fn main() {
    std::process::exit(run() as i32);
}

#[cfg(test)]
mod tests {
    use super::hello_id;
    #[test]
    fn hello_id_uses_root_only_for_root_euid() {
        assert_eq!(hello_id(0), "root");
        assert_eq!(hello_id(1000), "com.albox.system.alboxregctl");
    }

    #[test]
    fn connect_timeout_keeps_timeout_code() {
        let (code, exit, _) = super::classify(albox_ipc::Error::Timeout, true);
        assert_eq!((code.as_str(), exit), ("timeout", 3));
    }

    #[test]
    fn connect_remote_errors_keep_their_codes() {
        for expected in ["identity_refused", "id_in_use"] {
            let (code, exit, _) = super::classify(
                albox_ipc::Error::Remote {
                    code: expected.into(),
                    message: "refused".into(),
                },
                true,
            );
            assert_eq!(code, expected);
            assert_eq!(exit, 3);
        }
    }

    #[test]
    fn parse_args_broker_uid() {
        let omitted = super::parse_args(["list".into()]).unwrap();
        assert_eq!(omitted.broker_uid, None);

        let valid = super::parse_args(["--broker-uid".into(), "42".into(), "list".into()]).unwrap();
        assert_eq!(valid.broker_uid, Some(42));

        assert!(super::parse_args(["--broker-uid".into()]).is_err());
        for bad in ["abc", "-1", "4294967296"] {
            assert!(
                super::parse_args(["--broker-uid".into(), bad.into(), "list".into()]).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn classify_unexpected_peer_uid() {
        let (code, exit, _) = super::classify(
            albox_ipc::Error::UnexpectedPeerUid {
                expected: 42,
                got: 1000,
            },
            true,
        );
        assert_eq!((code.as_str(), exit), ("unexpected_peer_uid", 3));
    }

    #[test]
    fn resolve_broker_uid_missing_file_fails_closed() {
        let path = std::path::Path::new("/nonexistent/albox-ipc-broker/broker-uid");
        assert_eq!(super::resolve_broker_uid(Some(42), path), Ok(42));
        let (code, exit, reason) = super::resolve_broker_uid(None, path).unwrap_err();
        assert_eq!((code.as_str(), exit), ("broker_uid_unavailable", 3));
        assert!(
            reason.starts_with("broker uid: "),
            "unexpected reason: {reason}"
        );
    }
}

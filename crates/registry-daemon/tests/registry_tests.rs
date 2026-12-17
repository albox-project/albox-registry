use albox_ipc::{Client, Connection};
use registry_core::{
    acl::{allowed, authorize, Dispatcher, Identity, IdentityLookup, ProcStatReader},
    decl::{validate_declarations, DeclarationSet},
    store::{BootIdReader, RegistryStore},
};
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::{
    fs,
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::PathBuf,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[path = "../src/server.rs"]
mod server;
struct Boot(String);
impl BootIdReader for Boot {
    fn boot_id(&self) -> Result<String, String> {
        Ok(self.0.clone())
    }
}
struct Lookup;
impl IdentityLookup for Lookup {
    fn identify(&self, _: i32) -> Result<Identity, String> {
        Ok(Identity {
            app_id: "x".into(),
            start_time: 9,
            read: vec!["*".into()],
            write: vec!["*".into()],
            subscribe: vec!["*".into()],
        })
    }
}
struct Proc;
impl ProcStatReader for Proc {
    fn start_time(&self, _: i32) -> Result<u64, String> {
        Ok(9)
    }
}
struct BadProc;
impl ProcStatReader for BadProc {
    fn start_time(&self, _: i32) -> Result<u64, String> {
        Ok(10)
    }
}
struct PanicLookup;
impl IdentityLookup for PanicLookup {
    fn identify(&self, _: i32) -> Result<Identity, String> {
        panic!("dispatcher must not be called")
    }
}
fn temp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "registry-{name}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}
fn decls() -> DeclarationSet {
    let d = temp("decl");
    fs::write(
        d.join("demo.toml"),
        r#"[properties.temp]
type="int"
persistence="temporary"
default=3
[properties.temp.allowed]
min=0
max=10
[properties.persistent]
type="string"
default="hello"
"#,
    )
    .unwrap();
    validate_declarations(&d, true).unwrap()
}
#[test]
fn per_boot_temporary_and_persistent() {
    let root = temp("boot");
    let db = root.join("registry.db");
    let ds = decls();
    let mut s = RegistryStore::open_with_boot(&db, &ds, &Boot("boot-a".into())).unwrap();
    let temp_prop = &ds.items["demo.temp"].property;
    let str_prop = &ds.items["demo.persistent"].property;
    s.set("demo.temp", temp_prop, serde_json::json!(8), true)
        .unwrap();
    s.set(
        "demo.persistent",
        str_prop,
        serde_json::json!("saved"),
        true,
    )
    .unwrap();
    drop(s);
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("boot-a".into())).unwrap();
    assert_eq!(s.get("demo.temp", temp_prop).unwrap().value, 8);
    drop(s);
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("boot-b".into())).unwrap();
    assert_eq!(s.get("demo.temp", temp_prop).unwrap().value, 3);
    assert_eq!(s.get("demo.temp", temp_prop).unwrap().revision, 3);
    assert_eq!(s.get("demo.persistent", str_prop).unwrap().value, "saved");
    println!("REGISTRY_MIGRATION_AND_TEMP PASS");
}
#[test]
fn acl_classes() {
    let i = Identity {
        app_id: "x".into(),
        start_time: 1,
        read: vec!["demo.*".into()],
        write: vec!["demo.ok".into()],
        subscribe: vec!["*".into()],
    };
    assert!(allowed(0, "set", "x", true, None).is_ok());
    assert!(allowed(1501, "get", "x", false, None).is_ok());
    assert!(allowed(1501, "set", "x", false, None).is_err());
    assert!(allowed(1500, "set", "demo.ok", false, Some(&i)).is_ok());
    assert!(allowed(1500, "set", "demo.secret", false, Some(&i)).is_err());
    assert!(allowed(44, "get", "x", false, None).is_err());
    assert!(authorize(1500, 7, "get", "demo.ok", false, &Lookup, &Proc).is_ok());
    assert!(authorize(1500, 7, "get", "demo.ok", false, &Lookup, &BadProc).is_err());
    assert!(authorize(1501, 7, "get", "demo.ok", false, &PanicLookup, &BadProc).is_ok());
    assert!(authorize(1501, 7, "set", "demo.ok", false, &PanicLookup, &BadProc).is_err());
    println!("REGISTRY_KEY_ACL PASS");
}
#[test]
fn declarations_validate() {
    let d = temp("valid");
    fs::write(
        d.join("demo.toml"),
        "[properties.x]\ntype='bool'\ndefault=true\n",
    )
    .unwrap();
    assert!(validate_declarations(&d, true).is_ok());
    fs::write(
        d.join("bad.toml"),
        "[properties.x]\ntype='int'\ndefault=1\n[properties.x.allowed]\nmin=3\nmax=4\n",
    )
    .unwrap();
    assert!(validate_declarations(&d, true).is_err());
    println!("REGISTRY_DECL_VALIDATION PASS");
}
#[test]
fn corrupt_preserved() {
    let d = temp("corrupt");
    let db = d.join("registry.db");
    let bytes = b"not sqlite database";
    fs::write(&db, bytes).unwrap();
    assert!(
        RegistryStore::open_with_boot(&db, &DeclarationSet::default(), &Boot("boot".into()))
            .is_err()
    );
    assert_eq!(fs::read(&db).unwrap(), bytes);
    println!("REGISTRY_CORRUPT_PRESERVED PASS");
}
#[test]
fn subscribe_event_snapshot() {
    let d = temp("events");
    let db = d.join("registry.db");
    let ds = decls();
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("boot".into())).unwrap();
    let mut log = albox_ipc::EventLog::new(s.epoch, 4);
    let head = log.head();
    log.push(serde_json::json!({"key":"demo.temp","value":4}));
    assert_eq!(log.since(head).unwrap().len(), 1);
    println!("REGISTRY_SUBSCRIBE_SNAPSHOT PASS");
}
#[test]
fn no_sys_cycle() {
    assert!(!include_str!("../src/server.rs").contains("identify_pid"));
    println!("REGISTRY_NO_SYS_CYCLE PASS");
}

#[test]
fn corrupt_json_is_key_local_and_root_repair() {
    let root = temp("bad-json");
    let db = root.join("db.sqlite");
    let ds = decls();
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("boot".into())).unwrap();
    s.connection()
        .execute(
            "UPDATE prefs SET value_json='not-json' WHERE key='demo.temp'",
            [],
        )
        .unwrap();
    drop(s);
    let mut s = RegistryStore::open_with_boot(&db, &ds, &Boot("boot".into())).unwrap();
    let p = &ds.items["demo.temp"].property;
    assert_eq!(
        s.get("demo.temp", p).unwrap_err().code,
        "registry_type_mismatch"
    );
    assert_eq!(
        s.get("demo.persistent", &ds.items["demo.persistent"].property)
            .unwrap()
            .value,
        "hello"
    );
    s.set("demo.temp", p, serde_json::json!(4), true).unwrap();
    assert_eq!(s.get("demo.temp", p).unwrap().value, 4);
    let mode = fs::metadata(&db).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    println!("REGISTRY_CORRUPT_PRESERVED PASS");
}

#[test]
fn wildcard_acl_and_root_only_write() {
    let i = Identity {
        app_id: "x".into(),
        start_time: 9,
        read: vec!["demo.*".into()],
        write: vec!["demo.*".into()],
        subscribe: vec!["demo.*".into()],
    };
    assert!(allowed(1500, "get", "demo.temp", false, Some(&i)).is_ok());
    assert!(allowed(1500, "subscribe", "demo.temp", false, Some(&i)).is_ok());
    assert!(allowed(1500, "set", "demo.temp", true, Some(&i)).is_err());
    println!("REGISTRY_KEY_ACL PASS");
}

#[test]
fn real_subscribe_stream_is_ordered_and_once() {
    let root = temp("stream");
    let socket = root.join("registry.sock");
    let ds = decls();
    let db = root.join("db.sqlite");
    let store = RegistryStore::open_with_boot(&db, &ds, &Boot("boot".into())).unwrap();
    let state = registry_core::broker::RegistryState {
        decls: ds,
        store,
        events: albox_ipc::EventLog::new(1, 8),
        dispatcher: root.join("dispatcher.sock"),
    };
    let shared = Arc::new(Mutex::new(state));
    let listener = UnixListener::bind(&socket).unwrap();
    let state = shared.clone();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let connection = Connection::new(stream, Duration::from_secs(2)).unwrap();
        server::serve_connection_as(connection, state, Some(0));
    });
    let mut client = Client::connect(&socket, Duration::from_secs(2)).unwrap();
    let reply = client
        .request("subscribe", json!({"keys":["demo.temp"]}))
        .unwrap();
    assert!(
        reply.message.payload["snapshot"].is_array(),
        "subscribe reply: {}",
        reply.message.payload
    );
    assert_eq!(
        reply.message.payload["snapshot"].as_array().unwrap().len(),
        1
    );
    let epoch = reply.message.payload["epoch"].as_u64().unwrap_or(0);
    {
        let mut s = shared.lock().unwrap();
        let prop = s.decls.items["demo.temp"].property.clone();
        s.store.set("demo.temp", &prop, json!(5), true).unwrap();
        s.events
            .push(json!({"key":"demo.temp","value":5,"revision":2}));
    }
    let ev = client.recv_event().unwrap();
    assert_eq!(ev.message.op, "changed");
    assert_eq!(ev.message.payload["data"]["value"], 5);
    assert_eq!(ev.message.payload["epoch"], epoch);
    {
        let mut s = shared.lock().unwrap();
        let prop = s.decls.items["demo.temp"].property.clone();
        s.store.set("demo.temp", &prop, json!(6), true).unwrap();
        s.events
            .push(json!({"key":"demo.temp","value":6,"revision":3}));
    }
    let ev = client.recv_event().unwrap();
    assert_eq!(ev.message.payload["data"]["value"], 6);
    let mut s = shared.lock().unwrap();
    for n in 0..12 {
        s.events
            .push(json!({"key":"demo.temp","value":n,"revision":n}));
    }
    drop(s);
    let gap = client.recv_event().unwrap();
    assert_eq!(gap.message.op, "gap");
    println!("REGISTRY_SUBSCRIBE_SNAPSHOT PASS");
}

#[test]
fn boot_reset_and_epoch_are_atomic() {
    let root = temp("atomic");
    let db = root.join("db.sqlite");
    let ds = decls();
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("boot-a".into())).unwrap();
    let p = &ds.items["demo.temp"].property;
    s.connection()
        .execute("UPDATE prefs SET value_json='8' WHERE key='demo.temp'", [])
        .unwrap();
    s.connection().execute("CREATE TRIGGER deny_boot BEFORE UPDATE ON meta WHEN OLD.key='boot_id' BEGIN SELECT RAISE(ABORT,'deny'); END",[]).unwrap();
    let before_epoch = s.epoch;
    drop(s);
    assert!(RegistryStore::open_with_boot(&db, &ds, &Boot("boot-b".into())).is_err());
    let conn = rusqlite::Connection::open(&db).unwrap();
    let val: String = conn
        .query_row(
            "SELECT value_json FROM prefs WHERE key='demo.temp'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let epoch: String = conn
        .query_row("SELECT value FROM meta WHERE key='event_epoch'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let boot: String = conn
        .query_row("SELECT value FROM meta WHERE key='boot_id'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(val, "8");
    assert_eq!(epoch, before_epoch.to_string());
    assert_eq!(boot, "boot-a");
    let _ = p;
    println!("REGISTRY_MIGRATION_AND_TEMP PASS");
}

#[test]
fn fake_dispatcher_wire_identity_and_acl() {
    let root = temp("fake-dispatcher");
    let socket = root.join("dispatcher.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let t = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let c = Connection::new(stream, Duration::from_secs(2)).unwrap();
        let request = c.receive().unwrap();
        assert_eq!(request.message.op, "identify_pid");
        assert_eq!(request.message.payload["pid"], 77);
        c.reply(request.message.id,"identify_pid",json!({"app_id":"demo","start_time":9,"preferences":{"read":["demo.*"],"write":["demo.*"],"subscribe":["demo.*"]}}),None).unwrap();
    });
    let identity = Dispatcher { socket }.identify(77).unwrap();
    t.join().unwrap();
    assert_eq!(identity.app_id, "demo");
    assert!(authorize(1500, 77, "subscribe", "demo.temp", false, &Lookup, &Proc).is_ok());
    assert!(authorize(1500, 77, "set", "demo.secret", true, &Lookup, &Proc).is_err());
    assert!(authorize(1500, 77, "get", "demo.temp", false, &Lookup, &BadProc).is_err());
    println!("REGISTRY_KEY_ACL PASS");
}

fn restart_state(
    db: &std::path::Path,
    boot: &str,
    ds: DeclarationSet,
) -> Arc<Mutex<registry_core::broker::RegistryState>> {
    let store = RegistryStore::open_with_boot(db, &ds, &Boot(boot.into())).unwrap();
    let epoch = store.epoch;
    Arc::new(Mutex::new(registry_core::broker::RegistryState {
        decls: ds,
        store,
        events: albox_ipc::EventLog::new(epoch, 8),
        dispatcher: db.with_extension("dispatcher.sock"),
    }))
}

fn open_subscriber(
    state: Arc<Mutex<registry_core::broker::RegistryState>>,
    socket: PathBuf,
    payload: serde_json::Value,
) -> (Client, std::thread::JoinHandle<()>, serde_json::Value) {
    let listener = UnixListener::bind(&socket).unwrap();
    let server_state = state.clone();
    let worker = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let connection = Connection::new(stream, Duration::from_secs(2)).unwrap();
        server::serve_connection_as(connection, server_state, Some(0));
    });
    let mut client = Client::connect(socket, Duration::from_secs(2)).unwrap();
    let response = client
        .request("subscribe", payload)
        .unwrap()
        .message
        .payload;
    (client, worker, response)
}

fn stop_subscriber(
    client: Client,
    worker: std::thread::JoinHandle<()>,
    state: &Arc<Mutex<registry_core::broker::RegistryState>>,
) {
    drop(client);
    for n in 0..20 {
        if worker.is_finished() {
            break;
        }
        state
            .lock()
            .unwrap()
            .events
            .push(json!({"key":"demo.temp","value":n}));
        thread::sleep(Duration::from_millis(20));
    }
    worker.join().unwrap();
}

#[test]
fn subscribe_across_restart_and_new_boot_reports_gap_and_new_epoch() {
    let root = temp("restart-subscribe");
    let db = root.join("registry.db");
    let ds = decls();
    let first = restart_state(&db, "boot-1", ds.clone());
    {
        let mut state = first.lock().unwrap();
        let temp_prop = state.decls.items["demo.temp"].property.clone();
        let persistent_prop = state.decls.items["demo.persistent"].property.clone();
        state
            .store
            .set("demo.temp", &temp_prop, json!(7), true)
            .unwrap();
        state
            .store
            .set("demo.persistent", &persistent_prop, json!("custom"), true)
            .unwrap();
    }
    let (first_client, first_worker, first_reply) = open_subscriber(
        first.clone(),
        root.join("first.sock"),
        json!({"keys":["demo.temp","demo.persistent"]}),
    );
    let epoch_1 = first_reply["epoch"].as_u64().unwrap();
    let seq_1 = first_reply["seq"].as_u64().unwrap();
    stop_subscriber(first_client, first_worker, &first);

    let same_boot = restart_state(&db, "boot-1", ds.clone());
    let epoch_2 = same_boot.lock().unwrap().store.epoch;
    assert!(epoch_2 > epoch_1);
    let (same_client, same_worker, same_reply) = open_subscriber(
        same_boot.clone(),
        root.join("same-boot.sock"),
        json!({"keys":["demo.temp","demo.persistent"],"epoch":epoch_1,"after_seq":seq_1}),
    );
    assert_eq!(same_reply["gap"], true);
    assert_eq!(same_reply["epoch"], epoch_2);
    let same_snapshot = same_reply["snapshot"].as_array().unwrap();
    assert_eq!(
        same_snapshot
            .iter()
            .find(|v| v["key"] == "demo.temp")
            .unwrap()["value"],
        7
    );
    assert_eq!(
        same_snapshot
            .iter()
            .find(|v| v["key"] == "demo.persistent")
            .unwrap()["value"],
        "custom"
    );
    stop_subscriber(same_client, same_worker, &same_boot);

    let new_boot = restart_state(&db, "boot-2", ds);
    let epoch_3 = new_boot.lock().unwrap().store.epoch;
    assert!(epoch_3 > epoch_2);
    let (mut new_client, new_worker, new_reply) = open_subscriber(
        new_boot.clone(),
        root.join("new-boot.sock"),
        json!({"keys":["demo.temp","demo.persistent"],"epoch":epoch_2,"after_seq":0}),
    );
    assert_eq!(new_reply["gap"], true);
    assert_eq!(new_reply["epoch"], epoch_3);
    let snapshot = new_reply["snapshot"].as_array().unwrap();
    let temp_row = snapshot.iter().find(|v| v["key"] == "demo.temp").unwrap();
    assert_eq!(temp_row["value"], 3);
    assert_eq!(temp_row["revision"], 3);
    assert_eq!(
        snapshot
            .iter()
            .find(|v| v["key"] == "demo.persistent")
            .unwrap()["value"],
        "custom"
    );
    {
        let mut state = new_boot.lock().unwrap();
        let prop = state.decls.items["demo.temp"].property.clone();
        let entry = state.store.set("demo.temp", &prop, json!(4), true).unwrap();
        state
            .events
            .push(json!({"key":"demo.temp","value":entry.value,"revision":entry.revision}));
    }
    let changed = new_client.recv_event().unwrap();
    assert_eq!(changed.message.op, "changed");
    assert_eq!(changed.message.payload["epoch"], epoch_3);
    assert_eq!(changed.message.payload["data"]["value"], 4);
    stop_subscriber(new_client, new_worker, &new_boot);
    println!("REGISTRY_SUBSCRIBE_SNAPSHOT PASS");
}

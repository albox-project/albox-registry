use albox_ipc::{
    broker::{Broker, BrokerConfig},
    BusClient, Error, Kind, Message,
};
use albox_ipc_codegen::schema::{parse_acl, parse_interface};
use albox_registry_api::{
    parse_event, parse_request, GetReply, ListReply, RegistryEvent, RegistryEventPayload,
    RegistryOp, RegistryRequest, SubscribeReply, UnsubscribeReply, SERVICE_ID,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[path = "../src/server.rs"]
mod server;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "registry-iface-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn identity(d: &Path, id: &str, exe: &Path, uid: u32) {
    let p = d.join(format!("{id}.toml"));
    fs::write(
        &p,
        format!("id='{id}'\nexe='{}'\nuid={uid}\n", exe.display()),
    )
    .unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
}

fn start_broker(root: &Path) -> (PathBuf, Broker) {
    let bus = root.join("bus.sock");
    let ids = root.join("ids");
    fs::create_dir(&ids).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    for id in [
        "com.albox.system.registry",
        "com.albox.system.reader",
        "com.albox.system.writer",
        "com.albox.system.other",
    ] {
        identity(&ids, id, &exe, uid);
    }
    let mut cfg = BrokerConfig::new(&bus, &ids);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    (bus, Broker::start(cfg).unwrap())
}

fn config(root: &Path, bus: PathBuf) -> server::Config {
    let d = root.join("decl");
    fs::create_dir_all(&d).unwrap();
    fs::write(
        d.join("demo.toml"),
        r#""group.public"={type='int',default=1,read='public'}
"group.private"={type='int',default=2,read='private',read_access=['com.albox.system.reader'],write=['com.albox.system.writer']}
"group.write"={type='int',default=0,read='public',write=['com.albox.system.writer']}
"#,
    )
    .unwrap();
    server::Config {
        decl_dir: d,
        db: root.join("registry.db"),
        bus,
        allow_nonroot_owner: true,
        broker_uid: unsafe { libc::geteuid() },
    }
}

fn connect_ready(bus: &Path, id: &str) -> BusClient {
    let mut c =
        BusClient::connect(bus, id, Duration::from_secs(2), unsafe { libc::geteuid() }).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match req(&mut c, "list", json!({})) {
            Ok(_) => return c,
            Err(Error::Remote { code, .. }) if code == "target_unavailable" => {
                assert!(Instant::now() < deadline, "registry never became ready");
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return c,
        }
    }
}

fn req(c: &mut BusClient, op: &str, p: Value) -> Result<Message, Error> {
    c.request("com.albox.system.registry", op, p, Duration::from_secs(2))
}

fn assert_err_code(res: Result<Message, Error>, expected: &str) {
    match res {
        Err(Error::Remote { code, .. }) => assert_eq!(code, expected),
        other => panic!("expected error {expected}, got {other:?}"),
    }
}

fn assert_err(res: Result<Message, Error>, expected_code: &str, expected_msg: &str) {
    match res {
        Err(Error::Remote { code, message }) => {
            assert_eq!(code, expected_code);
            assert_eq!(message, expected_msg);
        }
        other => panic!("expected error ({expected_code}, {expected_msg}), got {other:?}"),
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn registry_interface_contract() {
    // Schema, ACL, literal op/event checks, exact ACL equality, round-trip.
    let root = repo_root();
    let iface_src = fs::read_to_string(root.join(
        "crates/albox-registry-api/files/albox-ipc/com.albox.system.registry.interface.toml",
    ))
    .unwrap();
    let acl_src =
        fs::read_to_string(root.join("files/albox-ipc/com.albox.system.registry.acl.toml"))
            .unwrap();
    let iface = parse_interface(&iface_src, Some(SERVICE_ID)).unwrap();
    let acl = parse_acl(&acl_src, Some(SERVICE_ID)).unwrap();
    assert_eq!(SERVICE_ID, "com.albox.system.registry");
    assert_eq!(iface.service, SERVICE_ID);
    assert_eq!(acl.service, SERVICE_ID);

    let mut op_names: Vec<&str> = RegistryOp::ALL.iter().map(|o| o.as_str()).collect();
    op_names.sort_unstable();
    assert_eq!(op_names, ["get", "list", "set", "subscribe", "unsubscribe"]);
    for op in RegistryOp::ALL {
        assert_eq!(RegistryOp::parse(op.as_str()), Some(*op));
    }
    assert_eq!(RegistryOp::parse("bogus"), None);

    let event_names: Vec<&str> = RegistryEvent::ALL.iter().map(|e| e.as_str()).collect();
    assert_eq!(event_names, ["changed"]);

    let acl_req_keys: BTreeSet<&str> = acl.requests.keys().map(String::as_str).collect();
    let op_set: BTreeSet<&str> = op_names.iter().copied().collect();
    assert_eq!(acl_req_keys, op_set);
    for (k, rule) in &acl.requests {
        assert_eq!(
            rule,
            &vec!["any".to_owned()],
            "request ACL mismatch for {k}"
        );
    }
    let acl_ev_keys: BTreeSet<&str> = acl.events.keys().map(String::as_str).collect();
    let ev_set: BTreeSet<&str> = event_names.iter().copied().collect();
    assert_eq!(acl_ev_keys, ev_set);
    assert_eq!(acl.events["changed"].to, vec!["any".to_owned()]);

    // Direct parse_request shape checks for set.
    let make_req = |op: &str, payload: Value| Message {
        version: albox_ipc::Version { major: 1, minor: 0 },
        id: 1,
        kind: Kind::Request,
        to: Some(SERVICE_ID.into()),
        from: Some("com.albox.system.writer".into()),
        op: op.into(),
        payload,
        fd: false,
        extra: Default::default(),
    };
    assert!(matches!(
        parse_request(&make_req("set", json!({"key": "k", "value": 1}))),
        Ok(RegistryRequest::Set(_))
    ));
    assert!(matches!(
        parse_request(&make_req(
            "set",
            json!({"key": "k", "value": 1, "extra": true})
        )),
        Ok(RegistryRequest::Set(_))
    ));
    assert!(parse_request(&make_req("set", json!(["k"]))).is_err());
    assert!(parse_request(&make_req("set", Value::Null)).is_err());
    assert!(parse_request(&make_req("set", json!({"key": "k"}))).is_err());

    // Live daemon tests.
    let tmp = TempDir::new("live");
    let (bus, broker) = start_broker(tmp.path());
    let cfg = config(tmp.path(), bus.clone());
    let db_path = cfg.db.clone();
    let _handle = thread::spawn(move || {
        let _ = server::serve(cfg);
    });

    let mut reader = connect_ready(&bus, "com.albox.system.reader");
    let mut writer = connect_ready(&bus, "com.albox.system.writer");
    let mut other = connect_ready(&bus, "com.albox.system.other");

    // set error precedence.
    assert_err(
        req(&mut writer, "set", json!({})),
        "invalid_request",
        "missing key",
    );
    assert_err(
        req(&mut writer, "set", json!(["k"])),
        "invalid_request",
        "missing key",
    );
    assert_err_code(
        req(&mut writer, "set", json!({"key": "no.such"})),
        "unknown_key",
    );
    assert_err_code(
        req(&mut other, "set", json!({"key": "demo.group.write"})),
        "permission_denied",
    );
    assert_err(
        req(&mut writer, "set", json!({"key": "demo.group.write"})),
        "invalid_request",
        "missing value",
    );
    assert_err_code(
        req(
            &mut writer,
            "set",
            json!({"key": "demo.group.write", "value": null}),
        ),
        "invalid_value",
    );

    // set ignores extra field on the wire.
    let set_ok = req(
        &mut writer,
        "set",
        json!({"key": "demo.group.write", "value": 7, "extra": "ignored"}),
    )
    .unwrap();
    assert_eq!(set_ok.payload["value"], 7);

    // get rejects array/null, ignores extra field, reply matches GetReply keys.
    assert_err(
        req(&mut reader, "get", json!(["k"])),
        "invalid_request",
        "missing key",
    );
    assert_err(
        req(&mut reader, "get", Value::Null),
        "invalid_request",
        "missing key",
    );
    let get_msg = req(
        &mut reader,
        "get",
        json!({"key": "demo.group.public", "extra": true}),
    )
    .unwrap();
    let get_keys: BTreeSet<&str> = get_msg
        .payload
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        get_keys,
        BTreeSet::from(["key", "value", "revision", "type"])
    );
    let _parsed_get: GetReply = serde_json::from_value(get_msg.payload).unwrap();

    // list accepts null/scalar/array/extra field; reply deserializes as ListReply.
    for p in [Value::Null, json!(42), json!([]), json!({"extra": 1})] {
        let msg = req(&mut reader, "list", p).unwrap();
        let _parsed: ListReply = serde_json::from_value(msg.payload).unwrap();
    }

    // Inject a type mismatch row in sqlite and confirm list error row deserializes.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE prefs SET value_json = '\"not-an-int\"' WHERE key = 'demo.group.public'",
            [],
        )
        .unwrap();
    }
    let mismatch_list = req(&mut reader, "list", json!({})).unwrap();
    let raw_mismatch_row = mismatch_list.payload["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["key"] == "demo.group.public")
        .unwrap();
    let mismatch_row_keys: BTreeSet<&str> = raw_mismatch_row
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(mismatch_row_keys, BTreeSet::from(["error", "key"]));
    let parsed_mismatch: ListReply = serde_json::from_value(mismatch_list.payload).unwrap();
    assert!(parsed_mismatch
        .keys
        .iter()
        .any(|r| r.key == "demo.group.public" && r.error.is_some()));

    // Restore valid value for subsequent tests.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE prefs SET value_json = '1' WHERE key = 'demo.group.public'",
            [],
        )
        .unwrap();
    }

    // subscribe rejects array/null, ignores extra field and non-u64 cursor.
    assert_err(
        req(&mut reader, "subscribe", json!(["k"])),
        "invalid_request",
        "missing keys",
    );
    assert_err(
        req(&mut reader, "subscribe", Value::Null),
        "invalid_request",
        "missing keys",
    );
    let sub_msg = req(
        &mut reader,
        "subscribe",
        json!({"keys": ["demo.group.private", "demo.group.write"], "epoch": "bad", "after_seq": -1, "extra": true}),
    )
    .unwrap();
    let sub_reply: SubscribeReply = serde_json::from_value(sub_msg.payload).unwrap();
    assert!(!sub_reply.gap);

    // changed event from-check.
    let _ = req(
        &mut writer,
        "set",
        json!({"key": "demo.group.write", "value": 9}),
    )
    .unwrap();
    let ev_msg = reader.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(ev_msg.kind, Kind::Event);
    let parsed_ev = parse_event(&ev_msg);
    assert!(matches!(
        parsed_ev,
        Some(Ok(RegistryEventPayload::Changed(_)))
    ));
    let spoofed = Message {
        from: Some("com.albox.system.other".into()),
        ..ev_msg
    };
    assert!(parse_event(&spoofed).is_none());

    // unsubscribe accepts null/scalar/array/extra field; reply is {}.
    for p in [Value::Null, json!(1), json!([]), json!({"extra": true})] {
        let msg = req(&mut reader, "unsubscribe", p).unwrap();
        assert_eq!(msg.payload, json!({}));
        let _u: UnsubscribeReply = serde_json::from_value(msg.payload).unwrap();
    }

    // Per-key ACL.
    assert!(req(&mut reader, "get", json!({"key": "demo.group.private"})).is_ok());
    assert_err_code(
        req(
            &mut reader,
            "set",
            json!({"key": "demo.group.private", "value": 3}),
        ),
        "permission_denied",
    );
    assert_err_code(
        req(&mut other, "get", json!({"key": "demo.group.private"})),
        "permission_denied",
    );
    assert_err_code(
        req(
            &mut other,
            "subscribe",
            json!({"keys": ["demo.group.private"]}),
        ),
        "permission_denied",
    );

    // Unknown op.
    assert_err_code(req(&mut reader, "bogus", json!({})), "unknown_op");

    drop(reader);
    drop(writer);
    drop(other);
    broker.shutdown();

    // Degraded startup: all 5 ops return registry_bad_declaration.
    let bad = TempDir::new("degraded");
    let (bad_bus, bad_broker) = start_broker(bad.path());
    let bad_decl = bad.path().join("bad_decl");
    fs::create_dir_all(&bad_decl).unwrap();
    fs::write(bad_decl.join("broken.toml"), "not valid = [toml").unwrap();
    let bad_cfg = server::Config {
        decl_dir: bad_decl,
        db: bad.path().join("registry.db"),
        bus: bad_bus.clone(),
        allow_nonroot_owner: true,
        broker_uid: unsafe { libc::geteuid() },
    };
    let _bad_handle = thread::spawn(move || {
        let _ = server::serve(bad_cfg);
    });
    let mut bad_client = connect_ready(&bad_bus, "com.albox.system.reader");
    for (op, payload) in [
        ("get", json!({"key": "group.public"})),
        ("set", json!({"key": "group.write", "value": 1})),
        ("list", json!({})),
        ("subscribe", json!({"keys": ["group.public"]})),
        ("unsubscribe", json!({})),
    ] {
        assert_err_code(
            req(&mut bad_client, op, payload),
            "registry_bad_declaration",
        );
    }
    drop(bad_client);
    bad_broker.shutdown();

    println!("REGISTRY_INTERFACE_CONTRACT PASS");
}

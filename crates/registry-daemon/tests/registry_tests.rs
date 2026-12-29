use albox_ipc::{
    broker::{Broker, BrokerConfig},
    BusClient, Error,
};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
#[path = "../src/server.rs"]
mod server;
fn temp(t: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "t845-{t}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}
fn identity(d: &std::path::Path, id: &str, exe: &std::path::Path, uid: u32) {
    let p = d.join(format!("{id}.toml"));
    fs::write(
        &p,
        format!("id='{id}'\nexe='{}'\nuid={uid}\n", exe.display()),
    )
    .unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap()
}
fn broker(r: &std::path::Path) -> (PathBuf, Broker) {
    let bus = r.join("bus.sock");
    let ids = r.join("ids");
    fs::create_dir(&ids).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    for id in [
        "com.albox.system.registry",
        "com.albox.system.reader",
        "com.albox.system.writer",
        "com.albox.system.other",
    ] {
        identity(&ids, id, &exe, uid)
    }
    let mut cfg = BrokerConfig::new(&bus, &ids);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    (bus, Broker::start(cfg).unwrap())
}
fn config(r: &std::path::Path, bus: PathBuf) -> server::Config {
    let d = r.join("decl");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("demo.toml"),r#""group.public"={type='int',default=1,read='public'}
"group.private"={type='int',default=2,read='private',read_access=['com.albox.system.reader'],write=['com.albox.system.writer']}
"group.closed"={type='int',default=3,read='private'}
"group.write"={type='int',default=0,read='public',write=['com.albox.system.writer']}
"#).unwrap();
    server::Config {
        decl_dir: d,
        db: r.join("registry.db"),
        bus,
        allow_nonroot_owner: true,
        broker_uid: unsafe { libc::geteuid() },
    }
}
fn running(r: &std::path::Path, bus: PathBuf) -> thread::JoinHandle<()> {
    let c = config(r, bus);
    thread::spawn(move || {
        let _ = server::serve(c);
    })
}
fn req(c: &mut BusClient, op: &str, p: serde_json::Value) -> Result<albox_ipc::Message, Error> {
    c.request("com.albox.system.registry", op, p, Duration::from_secs(2))
}
#[test]
fn broker_client_access() {
    let r = temp("client");
    let (bus, b) = broker(&r);
    let _s = running(&r, bus.clone());
    thread::sleep(Duration::from_millis(100));
    let mut root = BusClient::connect(&bus, "root", Duration::from_secs(2), unsafe { libc::geteuid() }).unwrap();
    let mut reader =
        BusClient::connect(&bus, "com.albox.system.reader", Duration::from_secs(2), unsafe { libc::geteuid() }).unwrap();
    assert_eq!(
        req(&mut root, "get", json!({"key":"demo.group.private"}))
            .unwrap()
            .payload["value"],
        2
    );
    req(
        &mut root,
        "set",
        json!({"key":"demo.group.private","value":6}),
    )
    .unwrap();
    assert_eq!(
        req(&mut root, "get", json!({"key":"demo.group.private"}))
            .unwrap()
            .payload["value"],
        6
    );
    assert!(req(&mut root, "list", json!({})).unwrap().payload["keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["key"] == "demo.group.private"));
    assert_eq!(
        req(&mut reader, "get", json!({"key":"demo.group.private"}))
            .unwrap()
            .payload["value"],
        6
    );
    assert!(
        matches!(req(&mut reader,"set",json!({"key":"demo.group.private","value":3})),Err(Error::Remote{code,..})if code=="permission_denied")
    );
    let listed = req(&mut reader, "list", json!({})).unwrap();
    assert!(listed.payload["keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["key"] == "demo.group.private"));
    assert!(!listed.payload["keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["key"] == "demo.group.closed"));
    assert!(!include_str!("../src/server.rs").contains("identify_pid"));
    assert!(!include_str!("../src/server.rs").contains("app.toml"));
    b.shutdown();
    println!("REGISTRY_BROKER_CLIENT PASS");
}
#[test]
fn subscribe_routed() {
    let r = temp("routed");
    let (bus, b) = broker(&r);
    let _s = running(&r, bus.clone());
    thread::sleep(Duration::from_millis(100));
    let mut root = BusClient::connect(&bus, "root", Duration::from_secs(2), unsafe { libc::geteuid() }).unwrap();
    let mut reader =
        BusClient::connect(&bus, "com.albox.system.reader", Duration::from_secs(2), unsafe { libc::geteuid() }).unwrap();
    let mut other =
        BusClient::connect(&bus, "com.albox.system.other", Duration::from_secs(2), unsafe { libc::geteuid() }).unwrap();
    let e = req(
        &mut other,
        "subscribe",
        json!({"keys":["demo.group.private"]}),
    )
    .unwrap_err();
    assert!(matches!(e,Error::Remote{code,..}if code=="permission_denied"));
    let mixed = req(
        &mut other,
        "subscribe",
        json!({"keys":["demo.group.public","demo.group.private"]}),
    )
    .unwrap_err();
    assert!(matches!(mixed,Error::Remote{code,..}if code=="permission_denied"));
    req(
        &mut root,
        "set",
        json!({"key":"demo.group.public","value":12}),
    )
    .unwrap();
    assert!(matches!(
        other.recv(Duration::from_secs(1)),
        Err(Error::Timeout)
    ));
    let p = req(
        &mut other,
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap()
    .payload;
    let epoch = p["epoch"].as_u64().unwrap();
    let seq = p["seq"].as_u64().unwrap();
    req(
        &mut reader,
        "subscribe",
        json!({"keys":["demo.group.private"]}),
    )
    .unwrap();
    println!("REGISTRY_SUBSCRIBE_ACCESS PASS");
    req(
        &mut root,
        "set",
        json!({"key":"demo.group.private","value":8}),
    )
    .unwrap();
    let got = reader.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(got.op, "changed");
    assert_eq!(got.from.as_deref(), Some("com.albox.system.registry"));
    assert_eq!(got.payload["epoch"], epoch);
    assert_eq!(got.payload["seq"], seq + 1);
    assert_eq!(got.payload["data"]["key"], "demo.group.private");
    assert!(matches!(
        other.recv(Duration::from_millis(100)),
        Err(Error::Timeout)
    ));
    req(
        &mut reader,
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap();
    req(
        &mut root,
        "set",
        json!({"key":"demo.group.private","value":11}),
    )
    .unwrap();
    assert!(matches!(
        reader.recv(Duration::from_millis(100)),
        Err(Error::Timeout)
    ));
    req(&mut reader, "unsubscribe", json!({})).unwrap();
    req(&mut other, "unsubscribe", json!({})).unwrap();
    req(
        &mut root,
        "set",
        json!({"key":"demo.group.public","value":13}),
    )
    .unwrap();
    assert!(matches!(
        reader.recv(Duration::from_millis(100)),
        Err(Error::Timeout)
    ));
    let catch_start = req(
        &mut other,
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap()
    .payload;
    let catch_epoch = catch_start["epoch"].as_u64().unwrap();
    let catch_seq = catch_start["seq"].as_u64().unwrap();
    req(&mut other, "unsubscribe", json!({})).unwrap();
    req(
        &mut root,
        "set",
        json!({"key":"demo.group.private","value":10}),
    )
    .unwrap();
    req(
        &mut root,
        "set",
        json!({"key":"demo.group.public","value":9}),
    )
    .unwrap();
    let catchup = req(
        &mut other,
        "subscribe",
        json!({"keys":["demo.group.public"],"epoch":catch_epoch,"after_seq":catch_seq}),
    )
    .unwrap()
    .payload;
    assert_eq!(catchup["gap"], false);
    let replay = other.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(replay.payload["data"]["key"], "demo.group.public");
    assert_eq!(replay.payload["seq"], catch_seq + 2);
    assert_eq!(replay.from.as_deref(), Some("com.albox.system.registry"));
    assert!(matches!(
        other.recv(Duration::from_millis(100)),
        Err(Error::Timeout)
    ));
    req(&mut other, "unsubscribe", json!({})).unwrap();
    let stale = req(
        &mut other,
        "subscribe",
        json!({"keys":["demo.group.public"],"epoch":epoch+1,"after_seq":0}),
    )
    .unwrap()
    .payload;
    assert_eq!(stale["gap"], true);
    req(&mut other, "unsubscribe", json!({})).unwrap();
    let cursor = seq;
    for n in 0..300 {
        req(
            &mut root,
            "set",
            json!({"key":"demo.group.public","value":n}),
        )
        .unwrap();
    }
    let old = req(
        &mut other,
        "subscribe",
        json!({"keys":["demo.group.public"],"epoch":epoch,"after_seq":cursor}),
    )
    .unwrap()
    .payload;
    assert_eq!(old["gap"], true);
    req(&mut other, "unsubscribe", json!({})).unwrap();
    drop(reader);
    drop(other);
    drop(root);
    b.shutdown();
    fs::remove_dir_all(r.join("ids")).unwrap();
    let (bus2, b2) = broker(&r);
    let _s2 = running(&r, bus2.clone());
    thread::sleep(Duration::from_millis(100));
    let _root2 = BusClient::connect(&bus2, "root", Duration::from_secs(2), unsafe { libc::geteuid() }).unwrap();
    let mut other2 =
        BusClient::connect(&bus2, "com.albox.system.other", Duration::from_secs(2), unsafe { libc::geteuid() }).unwrap();
    let next = req(
        &mut other2,
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap()
    .payload;
    assert_eq!(next["epoch"], epoch + 1);
    b2.shutdown();
    println!("REGISTRY_SUBSCRIBE_ROUTED PASS");
    println!("REGISTRY_SUBSCRIBE_SNAPSHOT PASS")
}
#[test]
fn subscriber_limit_and_replacement() {
    let r = temp("subscriber-limit");
    let bus = r.join("bus.sock");
    let ids = r.join("ids");
    fs::create_dir(&ids).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    identity(&ids, "com.albox.system.registry", &exe, uid);
    for n in 0..65 {
        identity(&ids, &format!("com.albox.system.sub-{n:02}"), &exe, uid);
    }
    let mut cfg = BrokerConfig::new(&bus, &ids);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    cfg.max_connections = 80;
    let b = Broker::start(cfg).unwrap();
    let worker = running(&r, bus.clone());
    thread::sleep(Duration::from_millis(100));
    let mut clients: Vec<BusClient> = (0..65)
        .map(|n| {
            BusClient::connect(
                &bus,
                format!("com.albox.system.sub-{n:02}"),
                Duration::from_secs(2),
                unsafe { libc::geteuid() },
            )
            .unwrap()
        })
        .collect();
    for client in clients.iter_mut().take(64) {
        req(client, "subscribe", json!({"keys":["demo.group.public"]})).unwrap();
    }
    let err = req(
        &mut clients[64],
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap_err();
    assert!(matches!(err,Error::Remote{code,..} if code=="too_many_subscribers"));
    req(
        &mut clients[0],
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap();
    req(&mut clients[0], "unsubscribe", json!({})).unwrap();
    req(
        &mut clients[64],
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap();
    drop(clients);
    b.shutdown();
    assert!(
        worker.is_finished() || {
            thread::sleep(Duration::from_millis(100));
            worker.is_finished()
        }
    );
    worker.join().expect("registry exits on broker shutdown");
    println!("REGISTRY_SUBSCRIBER_LIMIT PASS");
}
#[test]
fn wait_or_die() {
    let r = temp("wait");
    let c = config(&r, r.join("missing.sock"));
    let t = Instant::now();
    assert!(server::serve(c).is_err());
    assert!(t.elapsed() >= Duration::from_secs(9) && t.elapsed() < Duration::from_secs(11));
    let r2 = temp("closed");
    let (bus, b) = broker(&r2);
    let worker = running(&r2, bus.clone());
    thread::sleep(Duration::from_millis(150));
    b.shutdown();
    let closed = Instant::now();
    while !worker.is_finished() && closed.elapsed() < Duration::from_secs(3) {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(worker.is_finished(), "serve must stop when broker closes");
    worker.join().expect("server exits cleanly");
    println!("REGISTRY_WAIT_OR_DIE PASS")
}

#[test]
fn wrong_broker_uid_fails_closed() {
    let r = temp("wrong-uid");
    let (bus, b) = broker(&r);
    let mut c = config(&r, bus);
    c.broker_uid = unsafe { libc::geteuid() }.wrapping_add(1);
    let handle = thread::spawn(move || server::serve(c));
    let start = Instant::now();
    while !handle.is_finished() && start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(20));
    }
    let finished = handle.is_finished();
    b.shutdown();
    assert!(finished, "serve must fail promptly on unexpected broker uid");
    let err = handle.join().unwrap().unwrap_err();
    assert!(
        err.contains("unexpected peer uid"),
        "unexpected error: {err}"
    );
}

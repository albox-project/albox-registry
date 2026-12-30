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
fn start_broker_with_ids(
    bus: &std::path::Path,
    ids: &std::path::Path,
    max_connections: usize,
) -> Broker {
    let uid = unsafe { libc::getuid() };
    let mut cfg = BrokerConfig::new(bus, ids);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    cfg.max_connections = max_connections;
    Broker::start(cfg).unwrap()
}
fn wait_req(
    c: &mut BusClient,
    op: &str,
    p: serde_json::Value,
) -> Result<albox_ipc::Message, Error> {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match req(c, op, p.clone()) {
            Err(Error::Remote { ref code, .. }) if code == "target_unavailable" => {
                assert!(Instant::now() < deadline, "registry never became ready");
                thread::sleep(Duration::from_millis(25));
            }
            other => return other,
        }
    }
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
    let mut root = BusClient::connect(&bus, "root", Duration::from_secs(2), unsafe {
        libc::geteuid()
    })
    .unwrap();
    let mut reader = BusClient::connect(
        &bus,
        "com.albox.system.reader",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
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
    let mut root = BusClient::connect(&bus, "root", Duration::from_secs(2), unsafe {
        libc::geteuid()
    })
    .unwrap();
    let mut reader = BusClient::connect(
        &bus,
        "com.albox.system.reader",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
    let mut other = BusClient::connect(
        &bus,
        "com.albox.system.other",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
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
    let r2 = temp("routed-b2");
    let (bus2, b2) = broker(&r2);
    let _s2 = running(&r, bus2.clone());
    thread::sleep(Duration::from_millis(100));
    let _root2 = BusClient::connect(&bus2, "root", Duration::from_secs(2), unsafe {
        libc::geteuid()
    })
    .unwrap();
    let mut other2 = BusClient::connect(
        &bus2,
        "com.albox.system.other",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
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
    thread::sleep(Duration::from_millis(300));
    assert!(
        !worker.is_finished(),
        "registry must stay alive after broker shutdown"
    );
    let b2 = start_broker_with_ids(&bus, &ids, 80);
    let mut sub0 = BusClient::connect(
        &bus,
        "com.albox.system.sub-00",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
    wait_req(
        &mut sub0,
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap();
    drop(sub0);
    b2.shutdown();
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
    thread::sleep(Duration::from_millis(300));
    assert!(
        !worker.is_finished(),
        "serve must stay alive when broker closes"
    );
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
    assert!(
        finished,
        "serve must fail promptly on unexpected broker uid"
    );
    let err = handle.join().unwrap().unwrap_err();
    assert!(
        err.contains("unexpected peer uid"),
        "unexpected error: {err}"
    );
}

#[test]
fn daemon_process_reconnects_and_honors_sigterm() {
    use std::os::unix::process::ExitStatusExt;

    if std::env::var_os("ALBOX_T987_DAEMON_CHILD").is_some() {
        let dir = PathBuf::from(std::env::var_os("ALBOX_T987_DIR").unwrap());
        let bus = PathBuf::from(std::env::var_os("ALBOX_T987_BUS").unwrap());
        let _ = server::serve(config(&dir, bus));
        return;
    }

    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let r = temp("reconnect-proc");
    let bus = r.join("bus.sock");
    let ids = r.join("ids");
    fs::create_dir(&ids).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    for id in ["com.albox.system.registry", "com.albox.system.reader"] {
        identity(&ids, id, &exe, uid);
    }
    let b1 = start_broker_with_ids(&bus, &ids, 32);

    let child = std::process::Command::new(&exe)
        .arg("--exact")
        .arg("daemon_process_reconnects_and_honors_sigterm")
        .env("ALBOX_T987_DAEMON_CHILD", "1")
        .env("ALBOX_T987_DIR", &r)
        .env("ALBOX_T987_BUS", &bus)
        .spawn()
        .unwrap();
    let mut guard = ChildGuard(Some(child));
    let pid = guard.0.as_ref().unwrap().id();

    let mut root = BusClient::connect(&bus, "root", Duration::from_secs(2), unsafe {
        libc::geteuid()
    })
    .unwrap();
    let mut reader = BusClient::connect(
        &bus,
        "com.albox.system.reader",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
    wait_req(&mut root, "get", json!({"key":"demo.group.public"})).unwrap();

    req(
        &mut root,
        "set",
        json!({"key":"demo.group.public","value":42}),
    )
    .unwrap();
    assert_eq!(
        req(&mut reader, "get", json!({"key":"demo.group.public"}))
            .unwrap()
            .payload["value"],
        42
    );
    let sub1 = req(
        &mut reader,
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap()
    .payload;
    let before_epoch = sub1["epoch"].as_u64().unwrap();
    let seq = sub1["seq"].as_u64().unwrap();
    req(
        &mut root,
        "set",
        json!({"key":"demo.group.public","value":43}),
    )
    .unwrap();
    let ev1 = reader.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(ev1.op, "changed");
    assert_eq!(ev1.payload["epoch"], before_epoch);
    assert_eq!(ev1.payload["seq"], seq + 1);
    assert_eq!(ev1.payload["data"]["key"], "demo.group.public");
    assert_eq!(ev1.payload["data"]["value"], 43);

    drop(root);
    drop(reader);
    b1.shutdown();
    thread::sleep(Duration::from_millis(300));
    assert!(
        guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
        "daemon process must stay alive after broker shutdown"
    );

    let b2 = start_broker_with_ids(&bus, &ids, 32);
    let mut root2 = BusClient::connect(&bus, "root", Duration::from_secs(2), unsafe {
        libc::geteuid()
    })
    .unwrap();
    let got2 = wait_req(&mut root2, "get", json!({"key":"demo.group.public"})).unwrap();
    assert_eq!(got2.payload["value"], 43);

    let mut reader2 = BusClient::connect(
        &bus,
        "com.albox.system.reader",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
    req(
        &mut root2,
        "set",
        json!({"key":"demo.group.public","value":44}),
    )
    .unwrap();
    assert!(matches!(
        reader2.recv(Duration::from_millis(150)),
        Err(Error::Timeout)
    ));

    let sub2 = req(
        &mut reader2,
        "subscribe",
        json!({"keys":["demo.group.public"]}),
    )
    .unwrap()
    .payload;
    assert_eq!(sub2["epoch"].as_u64().unwrap(), before_epoch);
    assert_eq!(sub2["gap"], false);

    req(
        &mut root2,
        "set",
        json!({"key":"demo.group.public","value":45}),
    )
    .unwrap();
    let ev2 = reader2.recv(Duration::from_secs(2)).unwrap();
    assert_eq!(ev2.op, "changed");
    assert_eq!(ev2.from.as_deref(), Some("com.albox.system.registry"));
    assert_eq!(ev2.payload["epoch"], before_epoch);
    assert_eq!(ev2.payload["data"]["key"], "demo.group.public");
    assert_eq!(ev2.payload["data"]["value"], 45);
    assert!(guard.0.as_mut().unwrap().try_wait().unwrap().is_none());

    drop(root2);
    drop(reader2);
    b2.shutdown();
    thread::sleep(Duration::from_millis(300));
    assert!(
        guard.0.as_mut().unwrap().try_wait().unwrap().is_none(),
        "daemon must stay alive during reconnect outage"
    );

    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Some(s) = guard.0.as_mut().unwrap().try_wait().unwrap() {
            guard.0 = None;
            break s;
        }
        assert!(Instant::now() < deadline, "daemon did not exit on SIGTERM");
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.signal(), Some(libc::SIGTERM));
    println!("REGISTRY_RECONNECT PASS");
    println!("REGISTRY_DAEMON_SIGTERM PASS");
}

#[test]
fn degraded_state_survives_broker_restart() {
    let r = temp("degraded-reconnect");
    let bus = r.join("bus.sock");
    let ids = r.join("ids");
    fs::create_dir(&ids).unwrap();
    let uid = unsafe { libc::getuid() };
    let exe = std::env::current_exe().unwrap();
    identity(&ids, "com.albox.system.registry", &exe, uid);
    identity(&ids, "com.albox.system.reader", &exe, uid);
    let b1 = start_broker_with_ids(&bus, &ids, 32);

    let bad_decl = r.join("bad_decl");
    fs::create_dir_all(&bad_decl).unwrap();
    fs::write(bad_decl.join("broken.toml"), "not valid = [toml").unwrap();
    let cfg = server::Config {
        decl_dir: bad_decl,
        db: r.join("registry.db"),
        bus: bus.clone(),
        allow_nonroot_owner: true,
        broker_uid: unsafe { libc::geteuid() },
    };
    let worker = thread::spawn(move || {
        let _ = server::serve(cfg);
    });

    let mut c1 = BusClient::connect(
        &bus,
        "com.albox.system.reader",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
    let err1 = wait_req(&mut c1, "get", json!({"key":"demo.group.public"})).unwrap_err();
    let (code1, msg1) = match err1 {
        Error::Remote { code, message } => (code, message),
        other => panic!("expected remote error, got {other:?}"),
    };
    assert_eq!(code1, "registry_bad_declaration");
    drop(c1);
    b1.shutdown();
    thread::sleep(Duration::from_millis(300));
    assert!(!worker.is_finished());

    let b2 = start_broker_with_ids(&bus, &ids, 32);
    let mut c2 = BusClient::connect(
        &bus,
        "com.albox.system.reader",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
    let err2 = wait_req(&mut c2, "get", json!({"key":"demo.group.public"})).unwrap_err();
    let (code2, msg2) = match err2 {
        Error::Remote { code, message } => (code, message),
        other => panic!("expected remote error, got {other:?}"),
    };
    assert_eq!(code2, code1);
    assert_eq!(msg2, msg1);
    drop(c2);
    b2.shutdown();
    println!("REGISTRY_DEGRADED_RECONNECT PASS");
}

#[test]
fn send_failure_does_not_exit_daemon() {
    let r = temp("send-failure");
    let (bus, b) = broker(&r);
    let d = r.join("decl");
    fs::create_dir_all(&d).unwrap();
    let mut decl = String::new();
    for i in 0..22 {
        decl.push_str(&format!(
            "\"big.k{i}\"={{type='string',default='',read='public'}}\n"
        ));
    }
    fs::write(d.join("big.toml"), decl).unwrap();
    let cfg = server::Config {
        decl_dir: d,
        db: r.join("registry.db"),
        bus: bus.clone(),
        allow_nonroot_owner: true,
        broker_uid: unsafe { libc::geteuid() },
    };
    let worker = thread::spawn(move || {
        let _ = server::serve(cfg);
    });
    let mut root = BusClient::connect(&bus, "root", Duration::from_secs(2), unsafe {
        libc::geteuid()
    })
    .unwrap();
    wait_req(&mut root, "get", json!({"key":"big.big.k0"})).unwrap();
    let val = "x".repeat(3500);
    for i in 0..22 {
        req(
            &mut root,
            "set",
            json!({"key": format!("big.big.k{i}"), "value": val}),
        )
        .unwrap();
    }
    let _ = req(&mut root, "list", json!({}));
    assert!(
        !worker.is_finished(),
        "daemon must not exit on send failure"
    );
    let got = wait_req(&mut root, "get", json!({"key":"big.big.k0"})).unwrap();
    assert_eq!(got.payload["value"], val);
    drop(root);
    b.shutdown();
    println!("REGISTRY_SEND_FAILURE PASS");
}

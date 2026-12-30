use albox_ipc::{
    broker::{Broker, BrokerConfig},
    BusClient, Kind,
};
use registry_daemon::server::{self, Config};
use serde_json::{json, Value};
use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "alboxregctl-{}-{}-{}",
            unsafe { libc::getpid() },
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
static TEMP_COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.0.as_mut().unwrap().try_wait()
    }
    fn output(mut self) -> Output {
        let child = self.0.as_mut().unwrap();
        let status = child.wait().unwrap();
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_end(&mut stdout)
            .unwrap();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_end(&mut stderr)
            .unwrap();
        Output {
            status,
            stdout,
            stderr,
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn assert_nonroot() {
    assert_ne!(unsafe { libc::getuid() }, 0, "tests need a non-root uid");
}
fn identity(dir: &Path, id: &str, exe: &Path, uid: u32) {
    let file = dir.join(format!("{id}.toml"));
    fs::write(
        &file,
        format!("id='{id}'\nexe='{}'\nuid={uid}\n", exe.display()),
    )
    .unwrap();
    fs::set_permissions(file, fs::Permissions::from_mode(0o644)).unwrap();
}
fn broker(root: &Path, registry_exe: &Path) -> (PathBuf, Broker) {
    let bus = root.join("bus.sock");
    let ids = root.join("ids");
    fs::create_dir(&ids).unwrap();
    let uid = unsafe { libc::getuid() };
    identity(
        &ids,
        "com.albox.system.alboxregctl",
        &fs::canonicalize(env!("CARGO_BIN_EXE_alboxregctl")).unwrap(),
        uid,
    );
    identity(&ids, "com.albox.system.registry", registry_exe, uid);
    let mut cfg = BrokerConfig::new(&bus, &ids);
    cfg.root_uid = uid;
    cfg.trusted_owner = uid;
    (bus, Broker::start(cfg).unwrap())
}
fn setup(root: &Path, _registry_exe: &Path) -> (PathBuf, Broker) {
    let test_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let (bus, broker) = broker(root, &test_exe);
    let decl = root.join("decl");
    fs::create_dir(&decl).unwrap();
    fs::write(decl.join("demo.toml"), r#"
"g.num"={type='int',default=1,read='public',write=['com.albox.system.alboxregctl']}
"g.flag"={type='bool',default=false,read='public',write=['com.albox.system.alboxregctl']}
"g.lang"={type='enum',default='vi',allowed={values=['vi','en']},read='public',write=['com.albox.system.alboxregctl']}
"g.name"={type='string',default='abc',read='public',write=['com.albox.system.alboxregctl']}
"g.locked"={type='int',default=5,read='public'}
"g.secret"={type='int',default=9,read='private'}
"#).unwrap();
    let cfg = Config {
        decl_dir: decl,
        db: root.join("registry.db"),
        bus: bus.clone(),
        allow_nonroot_owner: true,
        broker_uid: unsafe { libc::geteuid() },
    };
    thread::spawn(move || {
        let _ = server::serve(cfg);
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let out = cli(&bus, &["get", "demo.g.num"]);
        if out.status.code() == Some(0) {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "registry did not become ready in time: code={:?} stdout={} stderr={}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        thread::sleep(Duration::from_millis(25));
    }
    (bus, broker)
}
fn spawn_cli(bus: &Path, args: &[&str]) -> ChildGuard {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_alboxregctl"));
    cmd.arg("--bus")
        .arg(bus)
        .arg("--broker-uid")
        .arg(unsafe { libc::geteuid() }.to_string())
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    ChildGuard(Some(cmd.spawn().unwrap()))
}
fn cli(bus: &Path, args: &[&str]) -> Output {
    spawn_cli(bus, args).output()
}
fn assert_out(out: Output, code: i32, text: &str) {
    assert_eq!(
        out.status.code(),
        Some(code),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8(out.stdout).unwrap(), text);
}
fn json_out(bus: &Path, args: &[&str]) -> (i32, Value, String) {
    let out = cli(bus, args);
    let code = out.status.code().unwrap();
    (
        code,
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
        String::from_utf8(out.stdout).unwrap(),
    )
}

#[test]
fn output() {
    assert_nonroot();
    let root = Temp::new();
    let exe = fs::canonicalize(env!("CARGO_BIN_EXE_alboxregctl")).unwrap();
    let (bus, _b) = setup(&root.0, &exe);
    assert_out(cli(&bus, &["get", "demo.g.num"]), 0, "OK demo.g.num = 1\n");
    assert!(String::from_utf8(cli(&bus, &["get", "demo.g.name"]).stdout)
        .unwrap()
        .starts_with("OK demo.g.name = abc"));
    assert!(
        String::from_utf8(cli(&bus, &["set", "demo.g.num", "7"]).stdout)
            .unwrap()
            .starts_with("OK demo.g.num = 7")
    );
    let list = String::from_utf8(cli(&bus, &["list"]).stdout).unwrap();
    let expected = ["g.flag", "g.lang", "g.locked", "g.name", "g.num"];
    let got: Vec<_> = list
        .lines()
        .map(|x| {
            x.split_whitespace()
                .nth(1)
                .unwrap()
                .strip_prefix("demo.")
                .unwrap()
        })
        .collect();
    assert_eq!(got, expected);
    assert!(!list.contains("g.secret"));
    assert!(
        String::from_utf8(cli(&bus, &["get", "demo.g.secret"]).stdout)
            .unwrap()
            .starts_with("FAILED permission_denied: ")
    );
    println!("ALBOXREGCTL_OUTPUT PASS");
}
#[test]
fn exit_codes() {
    assert_nonroot();
    let root = Temp::new();
    let exe = fs::canonicalize(env!("CARGO_BIN_EXE_alboxregctl")).unwrap();
    let (bus, _b) = setup(&root.0, &exe);
    assert_eq!(cli(&bus, &["get", "demo.g.num"]).status.code(), Some(0));
    for a in [
        &["set", "demo.g.locked", "1"][..],
        &["get", "demo.g.secret"],
        &["get", "demo.nope"],
    ] {
        assert_eq!(cli(&bus, a).status.code(), Some(1));
    }
    for a in [
        &[][..],
        &["frob"],
        &["set", "demo.g.num"],
        &["get", "a", "b"],
        &["--bogus", "list"],
    ] {
        assert_eq!(cli(&bus, a).status.code(), Some(2));
    }
    let missing = cli(&root.0.join("missing"), &["get", "demo.g.num"]);
    assert!(String::from_utf8_lossy(&missing.stdout).starts_with("FAILED bus_unreachable"));
    assert_eq!(missing.status.code(), Some(3));
    let empty = Temp::new();
    let (empty_bus, _b2) = broker(&empty.0, &exe);
    let out = cli(&empty_bus, &["get", "demo.g.num"]);
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("FAILED target_unavailable"));
    assert_eq!(out.status.code(), Some(3));
    println!("ALBOXREGCTL_EXIT_CODES PASS");
}
#[test]
fn json_output() {
    assert_nonroot();
    let root = Temp::new();
    let exe = fs::canonicalize(env!("CARGO_BIN_EXE_alboxregctl")).unwrap();
    let (bus, _b) = setup(&root.0, &exe);
    let (c, v, _) = json_out(&bus, &["--json", "get", "demo.g.num"]);
    assert_eq!(c, 0);
    assert_eq!(v["key"], "demo.g.num");
    assert_eq!(v["value"], 1);
    assert_eq!(v["type"], "int");
    let (c, v, _) = json_out(&bus, &["--json", "set", "demo.g.locked", "1"]);
    assert_eq!(c, 1);
    assert_eq!(v["code"], "permission_denied");
    let (c, v, _) = json_out(&bus, &["--json", "list"]);
    assert_eq!(c, 0);
    assert!(v["keys"].is_array());
    println!("ALBOXREGCTL_JSON PASS");
}
#[test]
fn typed_parse() {
    assert_nonroot();
    let root = Temp::new();
    let exe = fs::canonicalize(env!("CARGO_BIN_EXE_alboxregctl")).unwrap();
    let (bus, _b) = setup(&root.0, &exe);
    assert_eq!(
        cli(&bus, &["set", "demo.g.num", "42"]).status.code(),
        Some(0)
    );
    assert_eq!(
        json_out(&bus, &["--json", "get", "demo.g.num"]).1["value"],
        42
    );
    for (key, value) in [
        ("demo.g.num", "x"),
        ("demo.g.flag", "yes"),
        ("demo.g.lang", "fr"),
    ] {
        let out = cli(&bus, &["set", key, value]);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stdout).starts_with("FAILED invalid_value"));
    }
    assert_eq!(
        cli(&bus, &["set", "demo.g.flag", "true"]).status.code(),
        Some(0)
    );
    assert_eq!(
        json_out(&bus, &["--json", "get", "demo.g.flag"]).1["value"],
        true
    );
    assert_eq!(
        cli(&bus, &["set", "demo.g.lang", "en"]).status.code(),
        Some(0)
    );
    assert_eq!(
        cli(&bus, &["set", "demo.g.name", "42"]).status.code(),
        Some(0)
    );
    assert_eq!(
        json_out(&bus, &["--json", "get", "demo.g.name"]).1["value"],
        "42"
    );
    println!("ALBOXREGCTL_TYPED_PARSE PASS");
}
#[test]
fn list_row_errors() {
    assert_nonroot();
    let root = Temp::new();
    let test_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let (bus, broker) = broker(&root.0, &test_exe);
    let mut fake = BusClient::connect(
        &bus,
        "com.albox.system.registry",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
    let payload = json!({"keys":[{"key":"demo.g.broken","error":"store_error"}]});

    let plain = spawn_cli(&bus, &["list"]);
    let req = fake.recv(Duration::from_secs(3)).unwrap();
    assert_eq!(req.op, "list");
    fake.reply(&req, payload.clone()).unwrap();
    let out = plain.output();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "FAILED store_error: demo.g.broken\n"
    );

    let json_mode = spawn_cli(&bus, &["--json", "list"]);
    let req = fake.recv(Duration::from_secs(3)).unwrap();
    assert_eq!(req.op, "list");
    fake.reply(&req, payload.clone()).unwrap();
    let out = json_mode.output();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        payload
    );
    drop(fake);
    drop(broker);
    println!("ALBOXREGCTL_LIST_ERROR PASS");
}

#[test]
fn busy() {
    assert_nonroot();
    let root = Temp::new();
    let test_exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let (bus, broker) = broker(&root.0, &test_exe);
    // The test process has its own allowed identity and acts as the fake registry.
    identity(
        &root.0.join("ids"),
        "com.albox.system.registry",
        &fs::canonicalize(std::env::current_exe().unwrap()).unwrap(),
        unsafe { libc::getuid() },
    );
    let mut fake = BusClient::connect(
        &bus,
        "com.albox.system.registry",
        Duration::from_secs(2),
        unsafe { libc::geteuid() },
    )
    .unwrap();
    let first = spawn_cli(&bus, &["get", "demo.g.num"]);
    let req = fake.recv(Duration::from_secs(4)).unwrap();
    assert_eq!(req.kind, Kind::Request);
    let start = Instant::now();
    let mut second = spawn_cli(&bus, &["get", "demo.g.num"]);
    while second.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(4) {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "second client exceeded busy-ID deadline"
    );
    let second = second.output();
    assert_eq!(second.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&second.stdout).starts_with("FAILED id_in_use"));
    fake.reply(
        &req,
        json!({"key":"demo.g.num","value":1,"revision":1,"type":"int"}),
    )
    .unwrap();
    let first = first.output();
    assert_eq!(first.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&first.stdout),
        "OK demo.g.num = 1\n"
    );
    drop(fake);
    drop(broker);
    println!("ALBOXREGCTL_BUSY PASS");
}

#[test]
fn wrong_broker_uid_fails_closed() {
    assert_nonroot();
    let root = Temp::new();
    let exe = fs::canonicalize(env!("CARGO_BIN_EXE_alboxregctl")).unwrap();
    let (bus, _b) = setup(&root.0, &exe);
    let wrong_uid = unsafe { libc::geteuid() }.wrapping_add(1);
    let out = Command::new(env!("CARGO_BIN_EXE_alboxregctl"))
        .arg("--bus")
        .arg(&bus)
        .arg("--broker-uid")
        .arg(wrong_uid.to_string())
        .args(["get", "demo.g.num"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("FAILED unexpected_peer_uid: "),
        "stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
}

use registry_core::{
    acl::{may_read, may_write},
    decl::{check_installed_apps, validate_declarations, DeclarationSet},
    service::{self, RegistryState},
    store::{BootIdReader, RegistryStore},
};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
struct Boot(&'static str);
impl BootIdReader for Boot {
    fn boot_id(&self) -> Result<String, String> {
        Ok(self.0.into())
    }
}
fn temp(n: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "t845-{n}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}
fn decl(dir: &Path, text: &str) -> registry_core::decl::DeclarationSet {
    fs::write(dir.join("demo.toml"), text).unwrap();
    validate_declarations(dir, true).unwrap()
}
fn schema(v: u32, breaking: bool, persist: &str) -> String {
    format!("\"group.value\" = {{ type='int', default=3, persistence='{persist}', read='public', version={v}, breaking_change={breaking} }}\n\"group.secret\" = {{ type='int', default=4, read='private', write=['com.albox.app.a'], read_access=['com.albox.app.b'] }}\n\"group.enum\" = {{ type='enum', default='vi', allowed={{values=['vi','en']}}, read='public' }}\n\"group.flag\" = {{ type='bool', default=true, read='public' }}\n\"group.text\" = {{ type='string', default='x', read='public' }}\n")
}
#[test]
fn declaration_v2() {
    let d = temp("decl");
    let ds = decl(&d, &schema(1, false, "persistent"));
    let p = &ds.items["demo.group.value"].property;
    assert_eq!(p.version, 1);
    assert!(!p.breaking_change);
    assert!(p.write.is_empty());
    let cases = [
        (
            "v1",
            "[properties.x]\ntype='int'\ndefault=1",
            Some("demo.toml"),
        ),
        (
            "write_access",
            "\"x.y\"={type='int',default=1,read='public',write_access='root'}",
            None,
        ),
        ("missing_read", "\"x.y\"={type='int',default=1}", None),
        ("bad_read", "\"x.y\"={type='int',default=1,read='x'}", None),
        (
            "public_read_access",
            "\"x.y\"={type='int',default=1,read='public',read_access=['com.albox.app.a']}",
            None,
        ),
        (
            "root",
            "\"x.y\"={type='int',default=1,read='private',write=['root']}",
            None,
        ),
        (
            "bad_id",
            "\"x.y\"={type='int',default=1,read='private',write=['com.albox.app.A']}",
            None,
        ),
        (
            "org",
            "\"x.y\"={type='int',default=1,read='private',write=['org.x.y']}",
            None,
        ),
        (
            "no_group",
            "\"x\"={type='int',default=1,read='public'}",
            None,
        ),
        (
            "three",
            "\"x.y.z\"={type='int',default=1,read='public'}",
            None,
        ),
        (
            "version",
            "\"x.y\"={type='int',default=1,read='public',version=0}",
            None,
        ),
    ];
    for (name, text, contains) in cases {
        let q = temp(name);
        fs::write(q.join("demo.toml"), text).unwrap();
        let e = validate_declarations(&q, true).unwrap_err().to_string();
        assert!(contains.is_none_or(|s| e.contains(s)), "{e}");
    }
    let q = temp("overlong");
    fs::write(
        q.join("demo.toml"),
        format!(
            "\"{}.y\"={{type='int',default=1,read='public'}}",
            "a".repeat(62)
        ),
    )
    .unwrap();
    assert!(validate_declarations(&q, true).is_err());
    println!("REGISTRY_DECL_V2 PASS")
}
#[test]
fn access_ids() {
    let d = temp("access");
    let ds = decl(&d, &schema(1, false, "persistent"));
    let p = &ds.items["demo.group.secret"].property;
    assert!(may_read("root", p) && may_write("root", p));
    assert!(!may_read("com.albox.app.a", p) && may_write("com.albox.app.a", p));
    assert!(may_read("com.albox.app.b", p) && !may_write("com.albox.app.b", p));
    assert!(!may_read("com.albox.app.c", p) && !may_write("com.albox.app.c", p));
    let root_only = &ds.items["demo.group.value"].property;
    assert!(may_write("root", root_only));
    assert!(!may_write("com.albox.app.a", root_only));
    let mut s = RegistryState::open(ds.clone(), &temp("access-db").join("db")).unwrap();
    for (c, op, ok) in [
        ("com.albox.app.a", "set", true),
        ("com.albox.app.a", "get", false),
        ("com.albox.app.b", "get", true),
        ("com.albox.app.b", "set", false),
        ("com.albox.app.c", "get", false),
    ] {
        let r = service::handle(&mut s, c, op, json!({"key":"demo.group.secret","value":2}));
        assert_eq!(r.is_ok(), ok);
        if !ok {
            assert_eq!(r.unwrap_err().0, "permission_denied")
        }
    }
    for (caller, op, key, value, ok) in [
        ("root", "get", "demo.group.secret", json!(null), true),
        ("root", "set", "demo.group.secret", json!(9), true),
        (
            "com.albox.app.a",
            "set",
            "demo.group.secret",
            json!(5),
            true,
        ),
        (
            "com.albox.app.c",
            "set",
            "demo.group.secret",
            json!(5),
            false,
        ),
        (
            "com.albox.app.c",
            "get",
            "demo.group.value",
            json!(null),
            true,
        ),
        (
            "com.albox.app.c",
            "set",
            "demo.group.value",
            json!(5),
            false,
        ),
        (
            "com.albox.app.a",
            "set",
            "demo.group.value",
            json!(5),
            false,
        ),
    ] {
        let mut payload = json!({"key":key});
        if op == "set" {
            payload["value"] = value;
        }
        let result = service::handle(&mut s, caller, op, payload);
        assert_eq!(result.is_ok(), ok, "{caller} {op} {key}");
        if !ok {
            assert_eq!(result.unwrap_err().0, "permission_denied");
        }
    }
    println!("REGISTRY_ACCESS_IDS PASS")
}
#[test]
fn version_breaking() {
    let d = temp("version");
    let db = temp("db-version").join("db.sqlite");
    let ds = decl(&d, &schema(1, false, "persistent"));
    let mut s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    let p = &ds.items["demo.group.value"].property;
    s.set("demo.group.value", p, json!(8), true).unwrap();
    drop(s);
    fs::write(d.join("demo.toml"), schema(2, true, "persistent")).unwrap();
    let ds = validate_declarations(&d, true).unwrap();
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    let p = &ds.items["demo.group.value"].property;
    assert_eq!(s.get("demo.group.value", p).unwrap().value, 3);
    let reset = s.get("demo.group.value", p).unwrap();
    assert_eq!(reset.revision, 3);
    let r = reset.revision;
    drop(s);
    let mut s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    assert_eq!(s.get("demo.group.value", p).unwrap().revision, r);
    s.set("demo.group.value", p, json!(8), true).unwrap();
    drop(s);
    fs::write(d.join("demo.toml"), schema(3, false, "persistent")).unwrap();
    let ds = validate_declarations(&d, true).unwrap();
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    let p = &ds.items["demo.group.value"].property;
    assert_eq!(s.get("demo.group.value", p).unwrap().value, 8);
    let version: u32 = s
        .connection()
        .query_row(
            "SELECT version FROM prefs WHERE key='demo.group.value'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, 3);
    s.connection()
        .execute(
            "UPDATE prefs SET value_json='\"bad\"' WHERE key='demo.group.value'",
            [],
        )
        .unwrap();
    drop(s);
    let mut s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    assert_eq!(
        s.get("demo.group.value", p).unwrap_err().code,
        "registry_type_mismatch"
    );
    s.set("demo.group.value", p, json!(7), true).unwrap();
    println!("REGISTRY_VERSION_BREAKING PASS")
}
#[test]
fn temp_boot_only() {
    let d = temp("temporary");
    let db = temp("db-temp").join("db.sqlite");
    let ds = decl(&d, &schema(1, false, "temporary"));
    let mut s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    let p = &ds.items["demo.group.value"].property;
    s.set("demo.group.value", p, json!(8), true).unwrap();
    drop(s);
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    assert_eq!(s.get("demo.group.value", p).unwrap().value, 8);
    drop(s);
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("b")).unwrap();
    assert_eq!(s.get("demo.group.value", p).unwrap().value, 3);
    println!("REGISTRY_TEMP_BOOT_ONLY PASS")
}
#[test]
fn migrate_v1() {
    let d = temp("migrate");
    let db = temp("db-migrate").join("db");
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);CREATE TABLE prefs(key TEXT PRIMARY KEY,type_tag TEXT NOT NULL,value_json TEXT NOT NULL,revision INTEGER NOT NULL,updated_at INTEGER NOT NULL);PRAGMA user_version=1;").unwrap();
    c.execute(
        "INSERT INTO prefs VALUES('demo.group.value','int','8',4,0)",
        [],
    )
    .unwrap();
    drop(c);
    let ds = decl(&d, &schema(1, false, "persistent"));
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    assert_eq!(
        s.get("demo.group.value", &ds.items["demo.group.value"].property)
            .unwrap()
            .value,
        8
    );
    assert_eq!(
        s.get("demo.group.value", &ds.items["demo.group.value"].property)
            .unwrap()
            .revision,
        4
    );
    let ver: i64 = s
        .connection()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, 1);
    let col: i64 = s
        .connection()
        .query_row(
            "SELECT version FROM prefs WHERE key='demo.group.value'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(col, 1);
    drop(s);
    RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    let bad = temp("bad-user-version").join("db");
    let c = rusqlite::Connection::open(&bad).unwrap();
    c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE prefs(key TEXT PRIMARY KEY,type_tag TEXT NOT NULL,value_json TEXT NOT NULL,revision INTEGER NOT NULL,updated_at INTEGER NOT NULL); INSERT INTO prefs VALUES('x','int','1',1,0); PRAGMA user_version=3;").unwrap();
    drop(c);
    let before = fs::read(&bad).unwrap();
    let error = match RegistryStore::open_with_boot(&bad, &DeclarationSet::default(), &Boot("a")) {
        Ok(_) => panic!("unsupported database version opened"),
        Err(error) => error,
    };
    assert_eq!(error.code, "registry_corrupt");
    assert_eq!(fs::read(&bad).unwrap(), before);
    println!("REGISTRY_MIGRATE_V1 PASS")
}
#[test]
fn check_apps() {
    let d = temp("apps");
    let apps = temp("apps-root");
    fs::create_dir_all(apps.join("com.albox.app.a")).unwrap();
    fs::write(apps.join("com.albox.app.a/app.toml"), "").unwrap();
    let ds=decl(&d,"\"x.y\"={type='int',default=1,read='private',write=['com.albox.app.a','com.albox.system.foo']}\n");
    check_installed_apps(&ds, &apps).unwrap();
    fs::remove_file(apps.join("com.albox.app.a/app.toml")).unwrap();
    assert!(check_installed_apps(&ds, &apps).is_err());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("missing", apps.join("com.albox.app.a/app.toml")).unwrap();
        assert!(check_installed_apps(&ds, &apps).is_err());
    }
    println!("REGISTRY_CHECK_APPS PASS")
}
#[test]
fn duplicate_owner() {
    let d = temp("duplicate");
    fs::write(
        d.join("demo.toml"),
        "owner='demo'\n\"x.y\"={type='int',default=1,read='public'}",
    )
    .unwrap();
    assert!(validate_declarations(&d, true).is_err());
    let duplicate = temp("duplicate-key");
    fs::write(duplicate.join("demo.toml"), "\"x.y\"={type='int',default=1,read='public'}\n\"x.y\"={type='int',default=2,read='public'}").unwrap();
    assert!(validate_declarations(&duplicate, true).is_err());
    for stem in ["System.toml", "a.b.toml"] {
        let bad_stem = temp("bad-stem");
        fs::write(
            bad_stem.join(stem),
            "\"x.y\"={type='int',default=1,read='public'}",
        )
        .unwrap();
        assert!(validate_declarations(&bad_stem, true).is_err(), "{stem}");
    }
    println!("REGISTRY_DUP_OWNER PASS")
}
#[test]
fn corrupt_preserved() {
    let d = temp("corrupt");
    let db = d.join("db");
    let bytes = b"not sqlite";
    fs::write(&db, bytes).unwrap();
    assert!(RegistryStore::open_with_boot(&db, &DeclarationSet::default(), &Boot("a")).is_err());
    assert_eq!(fs::read(db).unwrap(), bytes);
    println!("REGISTRY_CORRUPT_PRESERVED PASS")
}
#[test]
fn typed_parse() {
    let p = |t: &str, allowed: Value| registry_core::decl::Property {
        r#type: t.into(),
        persistence: "persistent".into(),
        default: toml::Value::Integer(1),
        allowed: toml::Value::try_from(allowed).unwrap().try_into().unwrap(),
        write: vec![],
        read: "public".into(),
        read_access: vec![],
        version: 1,
        breaking_change: false,
    };
    let i = p("int", json!({}));
    assert_eq!(i.coerce(json!("7")), Some(json!(7)));
    assert_eq!(i.coerce(json!("x")), None);
    assert_eq!(i.coerce(json!(7)), Some(json!(7)));
    let mut b = i.clone();
    b.r#type = "bool".into();
    b.default = toml::Value::Boolean(true);
    assert_eq!(b.coerce(json!("true")), Some(json!(true)));
    assert_eq!(b.coerce(json!("yes")), None);
    let mut en = b.clone();
    en.r#type = "enum".into();
    en.allowed.values = Some(vec!["vi".into()]);
    en.default = toml::Value::String("vi".into());
    assert_eq!(en.coerce(json!("vi")), Some(json!("vi")));
    assert_eq!(en.coerce(json!("fr")), None);
    let mut st = en.clone();
    st.r#type = "string".into();
    st.allowed.values = None;
    st.default = toml::Value::String("x".into());
    assert_eq!(st.coerce(json!("7")), Some(json!("7")));
    println!("REGISTRY_TYPED_PARSE PASS")
}

#[test]
fn boot_reset_atomic() {
    let d = temp("atomic");
    let db = temp("atomic-db").join("db");
    let ds = decl(&d, &schema(1, false, "temporary"));
    let s = RegistryStore::open_with_boot(&db, &ds, &Boot("a")).unwrap();
    let before = s.epoch;
    s.connection()
        .execute(
            "UPDATE prefs SET value_json='8' WHERE key='demo.group.value'",
            [],
        )
        .unwrap();
    s.connection().execute_batch("CREATE TRIGGER deny_boot BEFORE UPDATE ON meta WHEN OLD.key='boot_id' BEGIN SELECT RAISE(ABORT,'deny'); END").unwrap();
    drop(s);
    assert!(RegistryStore::open_with_boot(&db, &ds, &Boot("b")).is_err());
    let c = rusqlite::Connection::open(&db).unwrap();
    let value: String = c
        .query_row(
            "SELECT value_json FROM prefs WHERE key='demo.group.value'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let epoch: String = c
        .query_row("SELECT value FROM meta WHERE key='event_epoch'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(value, "8");
    assert_eq!(epoch, before.to_string());
    println!("REGISTRY_MIGRATION_AND_TEMP PASS")
}
